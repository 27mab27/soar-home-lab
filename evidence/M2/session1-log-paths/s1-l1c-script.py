"""M2 session 1, test L1c: one denied attempt attacker -> victim:80 must give a deny line with policyid 0.
One SYN only: the socket is closed after 0.8 s, before Linux's first retransmission at 1 s. Check runs first."""
import sys, os, time, datetime
repo = sys.argv[1]
sys.path.insert(0, repo + "/tools/lab-session"); sys.path.insert(0, repo + "/tools"); sys.path.insert(0, os.path.dirname(__file__))
import lab_session as L, s1lib as S
print(f"== L1c at {datetime.datetime.now(datetime.timezone.utc):%Y-%m-%dT%H:%M:%SZ}")
rc = L.check(); print(f"check exit {rc}")
if rc != 0: sys.exit("check failed: test not run")
probe = r'''
import socket, time
s = socket.socket(); s.bind(("", 0)); port = s.getsockname()[1]; s.setblocking(False)
s.connect_ex(("10.77.20.10", 80)); time.sleep(0.8)
try:
    s.getpeername(); res = "CONNECTED"
except OSError:
    res = "no answer within 0.8 s"
s.close(); print(port, res, f"{time.time():.3f}")
'''
code, out = L.guest_exec("m1-attacker", "python3 - <<'PY'\n" + probe + "PY", timeout=30)
sport, *res, t_end = out.split(); print(f"attacker: source port {sport}: {' '.join(res)}")
q = f'index=lab_fortigate srcip=10.77.10.10 dstip=10.77.20.10 dstport=80 srcport={sport}'
found, deadline = None, time.time() + 180
while time.time() < deadline:
    rows = S.search(q + " | stats count", earliest="-15m")
    if rows and int(rows[0]["count"]) > 0: found = time.time(); break
    time.sleep(2)
if not found: sys.exit(f"no firewall line for source port {sport} within 180 s")
print(f"first deny line searchable {found - float(t_end):.1f} s after the attempt")
time.sleep(30)
rows = S.search(q + ' | eval lag=round(_indextime-_time,1) | sort _time | table _time lag logid type subtype srcport dstport action policyid policytype sessionid service crlevel', earliest="-15m")
print(f"== firewall lines for this attempt: {len(rows)}")
for r in rows: print("  " + S.mask(" ".join(f"{k}={r.get(k, '<none>')}" for k in ("_time","lag","logid","type","subtype","srcport","dstport","action","policyid","policytype","sessionid","service"))))
