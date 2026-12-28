"""M2 session 2 relay tests. Each calls check first (M2 rule).
  r1  a datagram from the Mac's own address is dropped and counted, and never reaches Splunk
  r2  firewall logs arrive: everything the FortiGate sent in ~100 s (capture) is in Splunk; fields; lag
  r3  Splunk restarted while the firewall sends (300 denied SYNs over ~150 s): nothing lost (capture vs Splunk)
  r4  the 200-connection loss test (L1d) again, through the relay, with the capture as ground truth
usage: s2-relay-tests-script.py REPO r1|r2|r3|r4"""
import datetime, os, socket, sys, threading, time
repo, which = sys.argv[1], sys.argv[2]
here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, repo + "/tools/lab-session"); sys.path.insert(0, repo + "/tools"); sys.path.insert(0, here)
import lab_session as L, s1lib as S, s2lib as R  # noqa: E402

now = lambda: datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")  # noqa: E731
print(f"== {which} at {now()}")
rc = L.check()
print(f"check exit {rc}")
if rc != 0:
    sys.exit("check failed: test not run")


def show_delta(before, after):
    d = R.delta(before, after)
    print("relay counter changes:", d if d else "none")


def example_event(spl, earliest):
    rows = S.search(spl + ' | head 1 | eval lag_s=round(_indextime-_time,1), time_utc=strftime(_time,"%Y-%m-%d %H:%M:%S") '
                    '| eval raw_start=substr(_raw,1,40) | table time_utc date time index host source sourcetype action policyid srcip dstip dstport lag_s raw_start',
                    earliest=earliest)
    print("example event:", S.mask(rows[0]) if rows else "none")


if which == "r1":
    before, st0 = R.counters()
    marker = f"m2-r1-{int(time.time())}"
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((R.MAC_IP, 0))
    s.sendto(f"<189>{marker} sent from the Mac's own address".encode(), (R.MAC_IP, 5514))
    print(f"sent 1 datagram from {s.getsockname()[0]}:{s.getsockname()[1]} to {R.MAC_IP}:5514, marker {marker}")
    s.close()
    time.sleep(5)
    after, st1 = R.counters()
    show_delta(before, after)
    print(f"dropped_by_source[{R.MAC_IP}]: {st0['dropped_by_source'].get(R.MAC_IP, 0)} -> {st1['dropped_by_source'].get(R.MAC_IP, 0)}")
    print("relay.log lines about it:", [l.split(' ', 2)[2] for l in L.tail(L.RELAY_LOG, 50) if R.MAC_IP in l and "dropping" in l][-1:])
    time.sleep(30)
    rows = S.search(f'index=* "{marker}" | stats count', earliest="-15m")
    print("Splunk, every index, events with the marker (after 35 s):", rows[0]["count"] if rows else "?")

elif which == "r2":
    cap_path = os.path.join(here, f"s2-r2-capture-{now()}.pcap")
    before, _ = R.counters()
    cap = R.start_capture(cap_path)
    t0 = time.time()
    sent, a0, a1 = R.attack(L, 32000, 10, 0.5, 60)
    print(f"attacker: {sent} denied SYNs to ports 32000-32009")
    time.sleep(80)  # also covers two of the forwarder's 34 s client-rst lines
    st = R.wait_relay_drained(60)
    time.sleep(15)
    print("capture:", R.stop_capture(cap))
    after, st = R.counters()
    show_delta(before, after)
    print("relay state", st["state"], "queue", st["queue_lines"], "peak", st.get("queue_peak_lines"), "last error", repr(st["last_error"]))
    print("capture vs Splunk:", R.compare(cap_path, t0))
    rows = S.search('index=lab_fortigate srcip=10.77.10.10 dstport>=32000 dstport<=32009 | stats dc(dstport) as ports count as lines values(action) as action',
                    earliest=str(int(t0) - 60))
    print("Splunk, the 10 denied SYNs:", rows)
    example_event("index=lab_fortigate srcip=10.77.10.10 dstport>=32000 dstport<=32009", str(int(t0) - 60))
    rows = S.search('index=lab_fortigate | stats count by source sourcetype host', earliest=str(int(t0) - 60))
    print("Splunk, source/sourcetype/host since the start:", rows)

elif which in ("r3", "r4"):
    cap_path = os.path.join(here, f"s2-{which}-capture-{now()}.pcap")
    before, _ = R.counters()
    cap = R.start_capture(cap_path)
    t0 = time.time()
    if which == "r3":
        lo, n, gap = 31000, 300, 0.5
        res = {}
        th = threading.Thread(target=lambda: res.update(r=R.attack(L, lo, n, gap, 400)))
        th.start()
        time.sleep(15)
        ts = time.time()
        rc1 = L.splunk_stop()
        rc2 = L.splunk_start()
        print(f"Splunk restarted {ts - t0:.0f} s into the traffic: stop exit {rc1}, start exit {rc2}, took {time.time() - ts:.0f} s")
        th.join()
        sent, a0, a1 = res["r"]
    else:
        lo, n, gap = 30000, 200, 0.01
        sent, a0, a1 = R.attack(L, lo, n, gap, 120)
    print(f"attacker: {sent} denied SYNs to ports {lo}-{lo + n - 1}, {a1 - a0 - 0.8:.1f} s")
    st = R.wait_relay_drained(300)
    time.sleep(20)
    print("capture:", R.stop_capture(cap))
    after, st = R.counters()
    show_delta(before, after)
    print("relay state", st["state"], "queue", st["queue_lines"], "peak", st.get("queue_peak_lines"), "last error", repr(st["last_error"]))
    print("capture vs Splunk:", R.compare(cap_path, t0))
    q = f"index=lab_fortigate srcip=10.77.10.10 dstip=10.77.20.10 dstport>={lo} dstport<={lo + n - 1}"
    rows = S.search(q + " | stats dc(dstport) as ports count as lines values(action) as action values(policyid) as policyid", earliest=str(int(t0) - 60))
    r = rows[0] if rows else {}
    have = {int(x["dstport"]) for x in S.search(q + " | stats count by dstport | fields dstport", earliest=str(int(t0) - 60))}
    gone = [p for p in range(lo, lo + n) if p not in have]
    print(f"Splunk: distinct destination ports {r.get('ports')} of {sent}; lines {r.get('lines')}; action {r.get('action')}; policyid {r.get('policyid')}")
    print(f"ports with no line: {len(gone)}" + (f" {gone[:20]}" if gone else ""))
    if which == "r3":
        print("forwarder:", S.search('index=_internal source=*metrics.log* group=tcpin_connections | stats count latest(_time) as last by hostname '
                                     '| eval last=strftime(last,"%H:%M:%S")', earliest="-3m"))
print(f"== {which} done at {now()}")
