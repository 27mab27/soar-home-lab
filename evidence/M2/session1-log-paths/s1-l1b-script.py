"""M2 session 1, test L1b: one SSH attempt attacker -> victim; the firewall's lines for it must be in
lab_fortigate with srcip, dstip, dstport, action, policyid and sessionid extracted; record the delay.
The attempt is one connection, password authentication with a wrong password for a user that does not
exist. Its source port (from the victim's journal) identifies the firewall's lines. Check runs first."""
import sys, os, time, datetime, secrets, re
repo = sys.argv[1]
sys.path.insert(0, repo + "/tools/lab-session"); sys.path.insert(0, repo + "/tools"); sys.path.insert(0, os.path.dirname(__file__))
import lab_session as L, s1lib as S
print(f"== L1b at {datetime.datetime.now(datetime.timezone.utc):%Y-%m-%dT%H:%M:%SZ}")
rc = L.check(); print(f"check exit {rc}")
if rc != 0: sys.exit("check failed: test not run")
user = "l1b" + secrets.token_hex(4)
cmd = f"""d=$(mktemp -d); printf '#!/bin/sh\\necho not-the-password\\n' > $d/askpass; chmod 700 $d/askpass
SSH_ASKPASS=$d/askpass SSH_ASKPASS_REQUIRE=force DISPLAY=none ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
 -o PubkeyAuthentication=no -o PreferredAuthentications=password -o NumberOfPasswordPrompts=1 -o ConnectTimeout=5 \
 -o LogLevel=ERROR {user}@10.77.20.10 true </dev/null 2>&1; echo "ssh exit $?"; rm -rf $d; date -u +%s.%N"""
code, out = L.guest_exec("m1-attacker", cmd, timeout=60)
print(f"attacker: {out.strip()}")
t_end = float(out.strip().split()[-1])
code, out = L.guest_exec("m1-victim", f"journalctl -u ssh.service --since -2min --no-pager | grep {user} | head -1")
print(f"victim journal: {out.strip()}")
sport = re.search(r"port (\d+)", out).group(1)
print(f"source port of the attempt: {sport}")
q = f'index=lab_fortigate srcip=10.77.10.10 dstip=10.77.20.10 srcport={sport}'
found, polls, deadline = None, 0, time.time() + 300
while time.time() < deadline:
    polls += 1
    rows = S.search(q + " | stats count", earliest="-15m")
    if rows and int(rows[0]["count"]) > 0:
        found = time.time(); break
    time.sleep(3)
if not found: sys.exit(f"no firewall line for source port {sport} within 300 s ({polls} searches)")
print(f"first firewall line searchable {found - t_end:.1f} s after the ssh attempt ended ({polls} searches, every ~3 s)")
time.sleep(60)  # anything else for the same connection
rows = S.search(q + ' | eval lag=round(_indextime-_time,1) | sort _time | table _time lag logid type subtype srcip srcport dstip dstport proto action policyid policyname sessionid duration sentpkt rcvdpkt trandisp', earliest="-15m")
print(f"== firewall lines for this connection after waiting 60 s more: {len(rows)}")
for r in rows: print("  " + S.mask(" ".join(f"{k}={r.get(k, '<none>')}" for k in ("_time","lag","logid","type","subtype","srcip","srcport","dstip","dstport","proto","action","policyid","policyname","sessionid","duration","sentpkt","rcvdpkt","trandisp"))))
