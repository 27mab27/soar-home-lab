"""M2 session 2: the firewall log relay (reviewer decision, docs/m2/decisions.md).

Docker Desktop loses the Mac side of a published UDP port when a sender's second datagram arrives
before the container listens, and the FortiGate makes that happen at every Splunk start
(docs/m2/limits.md). So the FortiGate's syslog no longer goes through Docker's UDP forwarding.
This process owns 192.168.64.1:5514/udp on the Mac instead:

  - It accepts datagrams only from the FortiGate's address (tools/lab-hosts), and drops and counts
    the rest. That is an address check, not proof of origin: a UDP sender can forge its address.
  - Each accepted datagram becomes one line on Splunk's TCP input, 127.0.0.1:5515, which Docker
    publishes on loopback only. The relay removes trailing CR, LF and NUL, and replaces any CR or LF
    inside the message with a space. Nothing else changes.
  - Lines wait in a bounded in-memory queue while Splunk cannot take them. A datagram that does not
    fit is dropped and counted.

Delivery: one TCP connection per batch of lines.
  1. Connect, then wait PROBE_S for the connection to stay open. Docker accepts a connection on a
     published TCP port even while nothing listens in the container, then closes it within
     milliseconds (measured: 2 ms). A connection that closes during this wait means "Splunk's input
     is not listening yet": the batch stays queued and the relay tries again later.
  2. Send the batch, then half-close (send FIN).
  3. Wait for Splunk to close its side. Docker closes the Mac side only after the container has
     read up to the FIN (measured), so that close means Splunk's input has read every line of the
     batch. Only then do the lines leave the queue.
     Any failure after sending began (no close within CONFIRM_S, a reset) sends the batch again
     later: a duplicate is possible, a silent loss is not, as far as this process can tell.
Not covered (docs/m2/limits.md):
  - lines that Splunk has read but not yet indexed when splunkd dies (its queues are in memory);
  - this process's queue, if the process dies;
  - datagrams the Mac drops before this process reads them (receive buffer full).

usage: lab-relay run [--listen IP] [--port N] [--allow IP ...] [--target HOST:PORT] [--state-dir DIR]
       lab-relay status [--state-dir DIR]
lab-session starts and stops it (relay-start, relay-stop, start, stop) and checks it (check).
Files in the state directory (default ~/.lab-session): relay.pid, relay-status.json; lab-session
appends this process's output to relay.log there. They hold counters and sender addresses, never
message contents.
"""
import argparse
import collections
import datetime
import json
import os
import select
import signal
import socket
import sys
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import labtls  # noqa: E402  (tools/labtls.py: lab_address reads tools/lab-hosts)

LISTEN_PORT = 5514
TARGET = "127.0.0.1:5515"
STATE_DIR = os.path.expanduser("~/.lab-session")
PID_NAME = "relay.pid"
STATUS_NAME = "relay-status.json"

PROBE_S = 0.3        # Docker closes a connection to a closed container port within ms (measured 2 ms)
CONFIRM_S = 10.0     # wait for Splunk's close after the FIN
CONNECT_S = 3.0
SEND_S = 10.0
QUEUE_MAX_LINES = 10000
QUEUE_MAX_BYTES = 16 * 1024 * 1024
BATCH_MAX_LINES = 1000
BATCH_MAX_BYTES = 1024 * 1024
BACKOFF_MIN_S, BACKOFF_MAX_S = 0.5, 5.0
RCVBUF = 4 * 1024 * 1024
STATUS_EVERY_S = 2.0
DRAIN_S = 10.0       # on stop: time to hand the queue to Splunk before exiting
MAX_SOURCES = 50     # distinct dropped senders kept in the status file; the rest count as "other"

COUNTERS = (
    "received",            # every datagram read from the socket
    "accepted",            # from an allowed address, queued
    "dropped_source",      # from any other address
    "dropped_empty",       # nothing left after removing trailing CR, LF, NUL
    "dropped_queue_full",  # allowed, but the queue was full
    "newlines_replaced",   # accepted datagrams that had a CR or LF inside
    "forwarded_lines",     # confirmed read by Splunk (see the module docstring)
    "forwarded_batches",
    "connect_failures",    # TCP connect failed: Splunk's port not published (container down)
    "not_ready",           # connected, but closed before sending: nothing listening in the container
    "send_failures",       # error while sending: the batch is sent again (duplicates possible)
    "unconfirmed",         # sent, but no clean close from Splunk: sent again (duplicates possible)
)


def iso(ts):
    if ts is None:
        return None
    return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")[:-4] + "Z"


def log(msg):
    print(f"{iso(time.time())} lab-relay[{os.getpid()}] {msg}", flush=True)


def to_line(data):
    """One datagram -> one line (bytes ending in LF), or None if nothing is left. Also returns whether a
    CR or LF inside had to be replaced."""
    line = data.rstrip(b"\r\n\x00")
    if not line:
        return None, False
    replaced = b"\n" in line or b"\r" in line
    if replaced:
        line = line.replace(b"\r", b" ").replace(b"\n", b" ")
    return line + b"\n", replaced


class Relay:
    def __init__(self, listen, allow, target, state_dir, probe_s=PROBE_S, confirm_s=CONFIRM_S,
                 queue_max_lines=QUEUE_MAX_LINES, queue_max_bytes=QUEUE_MAX_BYTES, drain_s=DRAIN_S):
        self.listen = listen
        self.allow = set(allow)
        self.target = target
        self.state_dir = state_dir
        self.probe_s = probe_s
        self.confirm_s = confirm_s
        self.queue_max_lines = queue_max_lines
        self.queue_max_bytes = queue_max_bytes
        self.drain_s = drain_s
        self.q = collections.deque()
        self.q_bytes = 0
        self.q_peak = 0                    # most lines ever waiting at once
        self.cv = threading.Condition()
        self.stop_rx = threading.Event()   # stop reading datagrams; the sender drains, then exits
        self.stop_tx = threading.Event()   # the sender must exit now
        self.c = {k: 0 for k in COUNTERS}  # plain dict, every key present: copied safely by the status writer
        self.by_source = {}
        self.state = "idle"
        self.last_error = ""
        self.last_forward = None
        self.started = time.time()

    # ------------------------------------------------------------ receiving
    def receive(self, sock):
        while not self.stop_rx.is_set():
            try:
                data, addr = sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError as e:
                if self.stop_rx.is_set():
                    break
                self.last_error = f"receive: {e}"
                time.sleep(0.2)
                continue
            self.c["received"] += 1
            src = addr[0]
            if src not in self.allow:
                self.c["dropped_source"] += 1
                key = src if (src in self.by_source or len(self.by_source) < MAX_SOURCES) else "other"
                if key not in self.by_source:
                    log(f"dropping datagrams from {src}: not an allowed sender (counted, not logged again)")
                self.by_source[key] = self.by_source.get(key, 0) + 1
                continue
            line, replaced = to_line(data)
            if line is None:
                self.c["dropped_empty"] += 1
                continue
            if replaced:
                self.c["newlines_replaced"] += 1
            with self.cv:
                if len(self.q) >= self.queue_max_lines or self.q_bytes + len(line) > self.queue_max_bytes:
                    full = True
                else:
                    full = False
                    self.q.append(line)
                    self.q_bytes += len(line)
                    self.q_peak = max(self.q_peak, len(self.q))
                    self.cv.notify()
            if full:
                if self.c["dropped_queue_full"] == 0:
                    log(f"queue full ({self.queue_max_lines} lines or {self.queue_max_bytes} bytes): dropping new datagrams (counted)")
                self.c["dropped_queue_full"] += 1
            else:
                self.c["accepted"] += 1

    # ------------------------------------------------------------ sending
    def set_state(self, state):
        if state != self.state:
            log(f"state: {state}" + (f" ({self.last_error})" if state.startswith("waiting") and self.last_error else ""))
            self.state = state

    def deliver(self, payload):
        """Hand one batch to Splunk. Returns (True, "") once Splunk has read all of it, else (False, counter)."""
        try:
            s = socket.create_connection(self.target, timeout=CONNECT_S)
        except OSError as e:
            self.last_error = f"connect {self.target[0]}:{self.target[1]}: {e}"
            return False, "connect_failures"
        try:
            # 1. Docker accepts even when nothing listens in the container, then closes at once.
            readable, _, _ = select.select([s], [], [], self.probe_s)
            if readable:
                self.last_error = "connection closed before sending: Splunk's input is not listening yet"
                return False, "not_ready"
            # 2. the batch, then FIN
            s.settimeout(SEND_S)
            try:
                s.sendall(payload)
                s.shutdown(socket.SHUT_WR)
            except OSError as e:
                self.last_error = f"send: {e}"
                return False, "send_failures"
            # 3. Splunk closes after reading up to our FIN (its raw TCP input sends nothing back)
            deadline = time.time() + self.confirm_s
            while True:
                left = deadline - time.time()
                if left <= 0:
                    self.last_error = f"no close from Splunk within {self.confirm_s:g} s of sending"
                    return False, "unconfirmed"
                s.settimeout(left)
                try:
                    data = s.recv(4096)
                except socket.timeout:
                    continue
                except OSError as e:
                    self.last_error = f"after sending: {e}"
                    return False, "unconfirmed"
                if not data:
                    return True, ""
        finally:
            s.close()

    def send_loop(self):
        backoff = BACKOFF_MIN_S
        while not self.stop_tx.is_set():
            with self.cv:
                while not self.q and not self.stop_rx.is_set() and not self.stop_tx.is_set():
                    self.cv.wait(1.0)
                if self.stop_tx.is_set() or (not self.q and self.stop_rx.is_set()):
                    return
                batch, size = [], 0
                for line in self.q:  # only this thread removes lines; the receiver appends under the lock
                    if batch and (len(batch) >= BATCH_MAX_LINES or size + len(line) > BATCH_MAX_BYTES):
                        break
                    batch.append(line)
                    size += len(line)
            ok, why = self.deliver(b"".join(batch))
            if ok:
                with self.cv:
                    for _ in batch:
                        self.q_bytes -= len(self.q.popleft())
                    empty = not self.q
                self.c["forwarded_lines"] += len(batch)
                self.c["forwarded_batches"] += 1
                self.last_forward = time.time()
                backoff = BACKOFF_MIN_S
                self.set_state("idle" if empty else "forwarding")
            else:
                self.c[why] += 1
                self.set_state(f"waiting for Splunk: {why}")
                if self.stop_tx.wait(backoff):
                    return
                backoff = min(backoff * 2, BACKOFF_MAX_S)

    # ------------------------------------------------------------ status
    def status(self):
        with self.cv:
            ql, qb = len(self.q), self.q_bytes
        now = time.time()
        return {
            "program": "lab-relay",
            "pid": os.getpid(),
            "started_utc": iso(self.started),
            "written_utc": iso(now),
            "written_epoch": round(now, 3),
            "listen": f"{self.listen[0]}:{self.listen[1]}/udp",
            "allow": sorted(self.allow),
            "target": f"{self.target[0]}:{self.target[1]}/tcp",
            "state": self.state,
            "queue_lines": ql,
            "queue_bytes": qb,
            "queue_peak_lines": self.q_peak,
            "queue_max_lines": self.queue_max_lines,
            "queue_max_bytes": self.queue_max_bytes,
            "counters": dict(self.c),
            "dropped_by_source": dict(self.by_source),
            "last_forward_utc": iso(self.last_forward),
            "last_error": self.last_error,
        }

    def write_status(self):
        path = os.path.join(self.state_dir, STATUS_NAME)
        tmp = path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(self.status(), f, indent=1, sort_keys=True)
            f.write("\n")
        os.replace(tmp, path)


def parse_target(text):
    host, _, port = text.rpartition(":")
    return host, int(port)


def run(args):
    listen_ip = args.listen or labtls.lab_address("splunk.lab.internal")
    allow = args.allow or [labtls.lab_address("fgt.lab.internal")]
    target = parse_target(args.target)
    os.makedirs(args.state_dir, mode=0o700, exist_ok=True)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, RCVBUF)
    except OSError:
        pass
    try:
        sock.bind((listen_ip, args.port))
    except OSError as e:
        log(f"cannot listen on {listen_ip}:{args.port}/udp: {e}")
        return 2
    sock.settimeout(0.5)
    relay = Relay((listen_ip, sock.getsockname()[1]), allow, target, args.state_dir, args.probe_s, args.confirm_s,
                  args.queue_max_lines, args.queue_max_bytes, args.drain_s)
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    pid_path = os.path.join(args.state_dir, PID_NAME)
    with open(pid_path, "w") as f:
        f.write(f"{os.getpid()}\n")
    rx = threading.Thread(target=relay.receive, args=(sock,), name="receive", daemon=True)
    tx = threading.Thread(target=relay.send_loop, name="send", daemon=True)
    rx.start()
    tx.start()
    log(f"listening on {relay.listen[0]}:{relay.listen[1]}/udp (receive buffer "
        f"{sock.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)} bytes); accepting only {', '.join(sorted(relay.allow))}; "
        f"forwarding to {target[0]}:{target[1]}/tcp")
    relay.write_status()
    while not stop.wait(STATUS_EVERY_S):
        relay.write_status()
    # stop: no new datagrams; give the queue to Splunk for up to drain_s
    relay.stop_rx.set()
    rx.join(2)
    sock.close()
    with relay.cv:
        relay.cv.notify_all()
    tx.join(relay.drain_s)
    relay.stop_tx.set()
    tx.join(CONFIRM_S + CONNECT_S + 1)
    relay.set_state("stopped")
    relay.write_status()
    c = relay.c
    log(f"stopped: accepted {c['accepted']}, forwarded {c['forwarded_lines']}, left in queue (lost) {len(relay.q)}, "
        f"dropped: source {c['dropped_source']}, queue full {c['dropped_queue_full']}, empty {c['dropped_empty']}")
    try:
        os.remove(pid_path)
    except OSError:
        pass
    return 0


def show_status(args):
    path = os.path.join(args.state_dir, STATUS_NAME)
    try:
        st = json.load(open(path))
    except (OSError, ValueError) as e:
        print(f"no status: {e}")
        return 1
    print(json.dumps(st, indent=1, sort_keys=True))
    return 0 if st.get("state") != "stopped" and time.time() - st.get("written_epoch", 0) < 3 * STATUS_EVERY_S else 1


def main(argv=None):
    p = argparse.ArgumentParser(prog="lab-relay", description="Firewall syslog relay: UDP on the lab address -> Splunk TCP on loopback.")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="run in the foreground (lab-session runs it in the background)")
    r.add_argument("--listen", help="address to bind (default: splunk.lab.internal in tools/lab-hosts)")
    r.add_argument("--port", type=int, default=LISTEN_PORT)
    r.add_argument("--allow", action="append", help="sender address to accept, repeatable (default: fgt.lab.internal)")
    r.add_argument("--target", default=TARGET, help="Splunk's TCP input, HOST:PORT")
    r.add_argument("--state-dir", default=STATE_DIR)
    r.add_argument("--probe-s", type=float, default=PROBE_S)
    r.add_argument("--confirm-s", type=float, default=CONFIRM_S)
    r.add_argument("--queue-max-lines", type=int, default=QUEUE_MAX_LINES)
    r.add_argument("--queue-max-bytes", type=int, default=QUEUE_MAX_BYTES)
    r.add_argument("--drain-s", type=float, default=DRAIN_S)
    s = sub.add_parser("status", help="print the status file")
    s.add_argument("--state-dir", default=STATE_DIR)
    args = p.parse_args(argv)
    return run(args) if args.cmd == "run" else show_status(args)


if __name__ == "__main__":
    sys.exit(main())
