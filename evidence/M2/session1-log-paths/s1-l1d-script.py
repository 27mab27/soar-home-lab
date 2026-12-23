"""M2 session 1, test L1d: 200 denied connections attacker -> victim, to 200 different ports (30000-30199),
one SYN each (sockets closed 0.8 s after their SYN, before the first retransmission), 10 ms apart.
Counted on the attacker (SYNs sent) and in Splunk (distinct destination ports). Check runs first."""
import sys, os, time, datetime
repo = sys.argv[1]
sys.path.insert(0, repo + "/tools/lab-session"); sys.path.insert(0, repo + "/tools"); sys.path.insert(0, os.path.dirname(__file__))
import lab_session as L, s1lib as S
print(f"== L1d at {datetime.datetime.now(datetime.timezone.utc):%Y-%m-%dT%H:%M:%SZ}")
rc = L.check(); print(f"check exit {rc}")
if rc != 0: sys.exit("check failed: test not run")
probe = r'''
import socket, time
t0 = time.time(); open_ = []; sent = 0; connected = 0
for port in range(30000, 30200):
    s = socket.socket(); s.setblocking(False); s.connect_ex(("10.77.20.10", port)); sent += 1
    open_.append((time.time(), s))
    while open_ and time.time() - open_[0][0] >= 0.8:
        _, o = open_.pop(0)
        try: o.getpeername(); connected += 1
        except OSError: pass
        o.close()
    time.sleep(0.01)
time.sleep(0.8)
for _, o in open_:
    try: o.getpeername(); connected += 1
    except OSError: pass
    o.close()
print(sent, connected, f"{t0:.3f}", f"{time.time():.3f}")
'''
code, out = L.guest_exec("m1-attacker", "python3 - <<'PY'\n" + probe + "PY", timeout=60)
sent, connected, t0, t1 = out.split()
print(f"attacker: SYNs sent to {sent} ports, connections answered {connected}, sending took {float(t1) - float(t0) - 0.8:.1f} s")
q = 'index=lab_fortigate srcip=10.77.10.10 dstip=10.77.20.10 dstport>=30000 dstport<=30199'
last, stable_since, deadline = -1, time.time(), time.time() + 240
while time.time() < deadline:
    rows = S.search(q + f' _time>={int(float(t0)) - 5} | stats dc(dstport) as ports count', earliest="-15m")
    n = int(rows[0]["ports"]) if rows else 0
    if n != last: last, stable_since = n, time.time()
    if n == 200 or time.time() - stable_since > 45: break
    time.sleep(5)
rows = S.search(q + f' _time>={int(float(t0)) - 5} | stats dc(dstport) as ports count as lines values(action) as action values(policyid) as policyid min(dstport) as lo max(dstport) as hi min(sessionid) as s1 max(sessionid) as s2', earliest="-15m")
r = rows[0] if rows else {}
print(f"Splunk: distinct destination ports {r.get('ports')} of {sent}; lines {r.get('lines')}; action {r.get('action')}; policyid {r.get('policyid')}; ports {r.get('lo')}-{r.get('hi')}; sessionid {r.get('s1')}-{r.get('s2')}")
missing = S.search(q + f' _time>={int(float(t0)) - 5} | stats count by dstport | fields dstport', earliest="-15m")
have = {int(x["dstport"]) for x in missing}
gone = [p for p in range(30000, 30200) if p not in have]
print(f"loss: {len(gone)} of {sent} ({100 * len(gone) / int(sent):.1f} %)" + (f"; missing ports: {gone}" if gone else ""))
rows = S.search('index=_internal source=*metrics.log* group=udpin_connections OR (group=per_source_thruput series="udp:5514") | stats count', earliest="-15m")
