"""Tests for tools/lab-relay (M2 session 2): source filter, one line per datagram, no loss while Splunk is
down or not yet listening, at-least-once when Splunk's close never comes, the queue bound, draining on stop,
and refusing a port that is taken.

Runs the relay as a subprocess against throwaway sockets on 127.0.0.1, with a fake Splunk TCP input in
this process. Touches no lab device and no lab file.   usage: python3 -I tools/tests/test_lab_relay.py
"""
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

TOOLS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RELAY = os.path.join(TOOLS, "lab-relay", "lab_relay.py")
FAILS = []


def free_port(kind=socket.SOCK_STREAM):
    s = socket.socket(socket.AF_INET, kind)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class FakeSplunk:
    """TCP server on 127.0.0.1. Modes: normal (read to EOF, then close), close (close at once without
    reading: what Docker does while nothing listens in the container), hold (read to EOF, then keep the
    connection open, so the relay never sees the close)."""

    def __init__(self, port, mode="normal"):
        self.mode = mode
        self.lines = []
        self.connections = 0
        self.held = []
        self.lock = threading.Lock()
        self.srv = socket.socket()
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", port))
        self.srv.listen(16)
        self.srv.settimeout(0.2)
        self.running = True
        self.t = threading.Thread(target=self.loop, daemon=True)
        self.t.start()

    def loop(self):
        while self.running:
            try:
                c, _ = self.srv.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            self.connections += 1
            if self.mode == "close":
                c.close()
                continue
            buf = b""
            c.settimeout(5)
            try:
                while True:
                    d = c.recv(65536)
                    if not d:
                        break
                    buf += d
            except OSError:
                pass
            with self.lock:
                self.lines += buf.decode().splitlines()
            if self.mode == "hold":
                self.held.append(c)
            else:
                c.close()

    def stop(self):
        self.running = False
        self.srv.close()
        for c in self.held:
            c.close()


class Relay:
    def __init__(self, allow, target_port, *extra):
        self.dir = tempfile.mkdtemp(prefix="lab-relay-test-")
        self.p = subprocess.Popen([sys.executable, "-I", RELAY, "run", "--listen", "127.0.0.1", "--port", "0",
                                   "--allow", allow, "--target", f"127.0.0.1:{target_port}", "--state-dir", self.dir,
                                   *extra], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        st = self.wait(lambda s: True, 10, "status file")
        self.port = int(st["listen"].split(":")[1].split("/")[0])
        self.tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    def status(self):
        try:
            return json.load(open(os.path.join(self.dir, "relay-status.json")))
        except (OSError, ValueError):
            return None

    def wait(self, pred, seconds, what):
        end = time.time() + seconds
        while time.time() < end:
            st = self.status()
            if st and pred(st):
                return st
            if self.p.poll() is not None and not (st and pred(st)):
                break
            time.sleep(0.1)
        raise AssertionError(f"timed out waiting for {what}; status {self.status()}")

    def send(self, *datagrams):
        for d in datagrams:
            self.tx.sendto(d, ("127.0.0.1", self.port))

    def stop(self):
        if self.p.poll() is None:
            self.p.send_signal(signal.SIGTERM)
        try:
            out, _ = self.p.communicate(timeout=30)
        except subprocess.TimeoutExpired:
            self.p.kill()
            out, _ = self.p.communicate()
        self.tx.close()
        return self.p.returncode, out


def c(st, key):
    return st["counters"][key]


def check(name, cond, detail=""):
    print(("ok   " if cond else "FAIL ") + name + (f"   ({detail})" if detail else ""))
    if not cond:
        FAILS.append(name)


def wait_until(pred, seconds):
    end = time.time() + seconds
    while time.time() < end:
        if pred():
            return True
        time.sleep(0.1)
    return False


def t_filter():
    port = free_port()
    splunk = FakeSplunk(port)
    r = Relay("192.0.2.1", port)  # TEST-NET-1: never this test's address
    r.send(b"<189>from-wrong-sender-1", b"<189>from-wrong-sender-2", b"<189>from-wrong-sender-3")
    st = r.wait(lambda s: c(s, "received") == 3, 5, "3 received")
    time.sleep(1)
    st = r.status()
    check("filter: datagrams from a sender not allowed are dropped and counted",
          c(st, "dropped_source") == 3 and c(st, "accepted") == 0 and st["dropped_by_source"] == {"127.0.0.1": 3}
          and splunk.connections == 0 and splunk.lines == [],
          f"dropped_source {c(st, 'dropped_source')}, by source {st['dropped_by_source']}, Splunk connections {splunk.connections}")
    r.stop()
    splunk.stop()


def t_lines():
    port = free_port()
    splunk = FakeSplunk(port)
    r = Relay("127.0.0.1", port)
    r.send(b"<189>a=1", b"<189>b=2\n", b"<189>c=3\r\n\x00", b"<189>d=4\ne=5", b"\r\n")
    st = r.wait(lambda s: c(s, "forwarded_lines") == 4, 10, "4 forwarded")
    check("lines: one line per datagram, trailing CR/LF/NUL removed, inner newline replaced, empty dropped",
          splunk.lines == ["<189>a=1", "<189>b=2", "<189>c=3", "<189>d=4 e=5"]
          and c(st, "dropped_empty") == 1 and c(st, "newlines_replaced") == 1 and st["queue_lines"] == 0,
          f"Splunk got {splunk.lines}; dropped_empty {c(st, 'dropped_empty')}, newlines_replaced {c(st, 'newlines_replaced')}")
    r.stop()
    splunk.stop()


def t_down_then_up():
    port = free_port()
    r = Relay("127.0.0.1", port)
    sent = [f"<189>seq={i:03d}".encode() for i in range(50)]
    r.send(*sent)
    st = r.wait(lambda s: s["queue_lines"] == 50 and c(s, "connect_failures") >= 1, 10, "50 queued, connect failing")
    splunk = FakeSplunk(port)
    st = r.wait(lambda s: c(s, "forwarded_lines") == 50, 15, "50 forwarded")
    check("Splunk down, then up: all 50 lines arrive, in order, none lost",
          splunk.lines == [x.decode() for x in sent] and st["queue_lines"] == 0,
          f"connect_failures {c(st, 'connect_failures')}, got {len(splunk.lines)} lines, in order {splunk.lines == [x.decode() for x in sent]}")
    r.stop()
    splunk.stop()


def t_not_listening():
    port = free_port()
    splunk = FakeSplunk(port, mode="close")
    r = Relay("127.0.0.1", port)
    sent = [f"<189>n={i:02d}".encode() for i in range(20)]
    r.send(*sent)
    st = r.wait(lambda s: c(s, "not_ready") >= 2, 10, "not_ready twice")
    early = list(splunk.lines)
    splunk.mode = "normal"
    st = r.wait(lambda s: c(s, "forwarded_lines") == 20, 15, "20 forwarded")
    check("accepted then closed at once (Docker, container not listening): nothing counted as sent, then all 20 arrive in order",
          early == [] and splunk.lines == [x.decode() for x in sent] and c(st, "send_failures") == 0,
          f"not_ready {c(st, 'not_ready')}, lines before {len(early)}, after {len(splunk.lines)}")
    r.stop()
    splunk.stop()


def t_unconfirmed():
    port = free_port()
    splunk = FakeSplunk(port, mode="hold")
    r = Relay("127.0.0.1", port, "--confirm-s", "1")
    r.send(b"<189>once=1")
    st = r.wait(lambda s: c(s, "unconfirmed") >= 1, 10, "unconfirmed")
    splunk.mode = "normal"
    st = r.wait(lambda s: c(s, "forwarded_lines") == 1, 15, "1 forwarded")
    n = splunk.lines.count("<189>once=1")
    check("no close from Splunk: the batch is sent again (at-least-once, so a duplicate, never a loss)",
          n >= 2 and st["queue_lines"] == 0, f"unconfirmed {c(st, 'unconfirmed')}, copies received {n}")
    r.stop()
    splunk.stop()


def t_queue_bound():
    port = free_port()
    r = Relay("127.0.0.1", port, "--queue-max-lines", "10")
    sent = [f"<189>q={i:02d}".encode() for i in range(15)]
    r.send(*sent)
    st = r.wait(lambda s: c(s, "received") == 15, 10, "15 received")
    check("queue bound: 10 kept, 5 dropped and counted", st["queue_lines"] == 10 and c(st, "dropped_queue_full") == 5
          and st["queue_peak_lines"] == 10,
          f"queue {st['queue_lines']}, peak {st['queue_peak_lines']}, dropped_queue_full {c(st, 'dropped_queue_full')}")
    splunk = FakeSplunk(port)
    st = r.wait(lambda s: c(s, "forwarded_lines") == 10, 15, "10 forwarded")
    check("queue bound: the 10 kept are the first 10, in order", splunk.lines == [x.decode() for x in sent[:10]],
          f"got {splunk.lines}")
    r.stop()
    splunk.stop()


def t_stop_drains():
    port = free_port()
    r = Relay("127.0.0.1", port)
    sent = [f"<189>d={i}".encode() for i in range(5)]
    r.send(*sent)
    r.wait(lambda s: s["queue_lines"] == 5, 10, "5 queued")
    splunk = FakeSplunk(port)
    code, out = r.stop()  # SIGTERM at once: the relay must hand the queue over before exiting
    st = r.status()
    check("stop: the queue is handed to Splunk before exit; pid file removed",
          code == 0 and splunk.lines == [x.decode() for x in sent] and st["state"] == "stopped" and st["queue_lines"] == 0
          and not os.path.exists(os.path.join(r.dir, "relay.pid")),
          f"exit {code}, got {len(splunk.lines)}, state {st['state']}, last log line: {out.strip().splitlines()[-1]}")
    splunk.stop()


def t_port_taken():
    holder = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    holder.bind(("127.0.0.1", 0))
    port = holder.getsockname()[1]
    d = tempfile.mkdtemp(prefix="lab-relay-test-")
    p = subprocess.run([sys.executable, "-I", RELAY, "run", "--listen", "127.0.0.1", "--port", str(port), "--allow", "127.0.0.1",
                        "--target", "127.0.0.1:9", "--state-dir", d], capture_output=True, text=True, timeout=20)
    holder.close()
    check("a port that is taken: the relay exits 2 and says so", p.returncode == 2 and "cannot listen" in p.stdout,
          p.stdout.strip())


if __name__ == "__main__":
    for t in (t_filter, t_lines, t_down_then_up, t_not_listening, t_unconfirmed, t_queue_bound, t_stop_drains, t_port_taken):
        try:
            t()
        except AssertionError as e:
            check(t.__name__, False, str(e))
    print("RESULT: " + ("pass" if not FAILS else "FAIL: " + ", ".join(FAILS)))
    sys.exit(1 if FAILS else 0)
