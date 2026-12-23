"""M2 session 1, test L1a: one failed SSH login on m1-victim must be searchable in lab_victim; record the
delay. The attempt comes from m1-attacker (policy 1), password authentication with a wrong password, for
a user that does not exist (no real account is touched). Calls lab-session check first (M2 rule)."""
import sys, os, time, datetime, secrets
repo = sys.argv[1]
sys.path.insert(0, repo + "/tools/lab-session"); sys.path.insert(0, repo + "/tools"); sys.path.insert(0, os.path.dirname(__file__))
import lab_session as L, s1lib as S
now = lambda: datetime.datetime.now(datetime.timezone.utc)
print(f"== L1a at {now():%Y-%m-%dT%H:%M:%SZ}")
rc = L.check(); print(f"check exit {rc}")
if rc != 0: sys.exit("check failed: test not run")
user = "l1a" + secrets.token_hex(4)
print(f"user name tried (does not exist on the victim): {user}")
cmd = f"""set -e
command -v ssh >/dev/null || {{ echo 'no ssh client on the attacker'; exit 9; }}
d=$(mktemp -d); printf '#!/bin/sh\\necho not-the-password\\n' > $d/askpass; chmod 700 $d/askpass
t0=$(date -u +%s.%N)
SSH_ASKPASS=$d/askpass SSH_ASKPASS_REQUIRE=force DISPLAY=none ssh -o BatchMode=no -o StrictHostKeyChecking=no \
  -o UserKnownHostsFile=/dev/null -o PubkeyAuthentication=no -o PreferredAuthentications=password \
  -o NumberOfPasswordPrompts=1 -o ConnectTimeout=5 -o LogLevel=ERROR {user}@10.77.20.10 true </dev/null 2>&1 || echo "ssh exit $?"
t1=$(date -u +%s.%N); rm -rf $d; echo "attacker clock: start $t0 end $t1"
"""
code, out = L.guest_exec("m1-attacker", cmd, timeout=60)
t_mac = time.time()
print(f"attacker (guest exit {code}):\n{out.strip()}")
t1 = float(out.strip().split()[-1])
code, out = L.guest_exec("m1-victim", f"journalctl -u ssh.service --since '-2min' --no-pager -o short-iso-precise | grep {user}")
print(f"victim journal (ssh.service) lines with {user}:\n{out.strip()}")
deadline = time.time() + 240; found = None; polls = 0
while time.time() < deadline:
    polls += 1
    rows = S.search(f'index=lab_victim "{user}" | stats count min(_time) as t max(_indextime) as it', earliest="-15m")
    if rows and int(rows[0]["count"]) > 0:
        found = (time.time(), rows[0]); break
    time.sleep(2)
if not found:
    sys.exit(f"NOT FOUND in lab_victim within 240 s ({polls} searches)")
seen, r = found
print(f"searchable after {seen - t1:.1f} s (from the end of the ssh attempt on the attacker's clock to the first search that found it; searches every ~2 s, {polls} searches)")
print(f"events: {r['count']}; event time -> index time: {float(r['it']) - float(r['t']):.1f} s")
rows = S.search(f'index=lab_victim "{user}" | eval lag=_indextime-_time | table _time host source sourcetype index lag _raw', earliest="-15m")
for x in rows:
    print(f"- _time={x['_time']} host={x['host']} source={x['source']} sourcetype={x['sourcetype']} index={x['index']} lag={float(x['lag']):.1f}s")
    print(f"  _raw={x['_raw'][:600]}")
