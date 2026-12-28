"""Helpers for M2 session 2 tests (the relay). Ground truth for loss: a packet capture on bridge100 of every
datagram the FortiGate sends to 192.168.64.1:5514, matched to Splunk events by the FortiGate's nanosecond
eventtime. Captures hold the serial: they stay here (raw), only counts are printed."""
import collections, json, os, re, struct, subprocess, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import s1lib as S  # noqa: E402

STATUS = os.path.expanduser("~/.lab-session/relay-status.json")
FGT_IP, MAC_IP = "192.168.64.4", "192.168.64.1"


def relay_status():
    try:
        return json.load(open(STATUS))
    except (OSError, ValueError):
        return None


def counters():
    st = relay_status() or {}
    return dict(st.get("counters", {})), st


def delta(before, after):
    return {k: after.get(k, 0) - before.get(k, 0) for k in after if after.get(k, 0) != before.get(k, 0)}


def start_capture(path):
    p = subprocess.Popen(["/usr/sbin/tcpdump", "-i", "bridge100", "-n", "-s", "0", "-U", "-w", path,
                          f"udp and dst host {MAC_IP} and dst port 5514 and src host {FGT_IP}"],
                         stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    time.sleep(1.5)
    if p.poll() is not None:
        raise RuntimeError("tcpdump did not start: " + p.stderr.read())
    return p


def stop_capture(p):
    p.terminate()
    try:
        _, err = p.communicate(timeout=10)
    except subprocess.TimeoutExpired:
        p.kill()
        _, err = p.communicate()
    return " ".join(l for l in err.splitlines() if "packets" in l)


def pcap_payloads(path):
    """UDP payloads (bytes) from an Ethernet pcap (tcpdump -w)."""
    data = open(path, "rb").read()
    magic = data[:4]
    endian = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    linktype = struct.unpack(endian + "I", data[20:24])[0]
    assert linktype == 1, f"linktype {linktype}"
    i, out = 24, []
    while i + 16 <= len(data):
        _, _, incl, _ = struct.unpack(endian + "IIII", data[i:i + 16])
        pkt = data[i + 16:i + 16 + incl]
        i += 16 + incl
        if len(pkt) < 42 or pkt[12:14] != b"\x08\x00":
            continue
        ihl = (pkt[14] & 0x0F) * 4
        if pkt[14 + 9] != 17:
            continue
        frag = struct.unpack(">H", pkt[14 + 6:14 + 8])[0]
        if frag & 0x3FFF:
            out.append(None)  # a fragment: counted, not parsed
            continue
        out.append(pkt[14 + ihl + 8:])
    return out


def eventtimes_from_capture(path):
    pls = pcap_payloads(path)
    ets, none = [], 0
    for p in pls:
        m = re.search(rb"eventtime=(\d+)", p or b"")
        if m:
            ets.append(m.group(1).decode())
        else:
            none += 1
    return ets, none, len(pls)


def splunk_eventtimes(earliest_epoch):
    rows = S.search('index=lab_fortigate | rex "eventtime=(?<et>\\d+)" | stats count by et',
                    earliest=str(int(earliest_epoch) - 600), latest="now")
    return {r["et"]: int(r["count"]) for r in rows if r.get("et")}


def compare(capture_path, earliest_epoch):
    """Every datagram the FortiGate sent (capture) against Splunk, by eventtime."""
    ets, no_et, total = eventtimes_from_capture(capture_path)
    sent = collections.Counter(ets)
    got = splunk_eventtimes(earliest_epoch)
    missing = sum(max(0, n - got.get(et, 0)) for et, n in sent.items())
    extra = sum(max(0, got.get(et, 0) - n) for et, n in sent.items())
    return {"captured_datagrams": total, "captured_without_eventtime": no_et, "distinct_eventtimes": len(sent),
            "found_in_splunk": sum(min(n, got.get(et, 0)) for et, n in sent.items()),
            "missing_in_splunk": missing, "duplicates_in_splunk": extra,
            "missing_examples": [et for et, n in sent.items() if got.get(et, 0) < n][:5]}


def wait_relay_drained(seconds=180):
    end = time.time() + seconds
    while time.time() < end:
        st = relay_status()
        if st and st.get("queue_lines") == 0 and not str(st.get("state", "")).startswith("waiting"):
            return st
        time.sleep(2)
    return relay_status()


ATTACK = r'''
import socket, time, sys
lo, n, gap = int(sys.argv[1]), int(sys.argv[2]), float(sys.argv[3])
t0 = time.time(); open_ = []; sent = 0
for port in range(lo, lo + n):
    s = socket.socket(); s.setblocking(False); s.connect_ex(("10.77.20.10", port)); sent += 1
    open_.append((time.time(), s))
    while open_ and time.time() - open_[0][0] >= 0.8:
        open_.pop(0)[1].close()
    time.sleep(gap)
time.sleep(0.8)
for _, o in open_: o.close()
print(sent, f"{t0:.3f}", f"{time.time():.3f}")
'''


def attack(L, lo, n, gap, timeout):
    """Denied SYNs attacker -> victim, one per port, each socket closed 0.8 s after its SYN (as L1d).
    Runs in the background on the attacker (the guest-agent call waits at most 30 s) and is polled."""
    code, out = L.guest_exec("m1-attacker", f"rm -f /tmp/m2s2-attack.out; cat > /tmp/m2s2-attack.py <<'PY'\n{ATTACK}PY\n"
                             f"nohup python3 /tmp/m2s2-attack.py {lo} {n} {gap} > /tmp/m2s2-attack.out 2>&1 &", timeout=30)
    if code != 0:
        raise RuntimeError(f"attack did not start: {code} {out}")
    end = time.time() + timeout
    while time.time() < end:
        time.sleep(3)
        code, out = L.guest_exec("m1-attacker", "cat /tmp/m2s2-attack.out 2>/dev/null", timeout=30)
        parts = (out or "").split()
        if len(parts) == 3:
            return int(parts[0]), float(parts[1]), float(parts[2])
    raise RuntimeError(f"attack gave no result in {timeout} s: {out!r}")
