"""M2 session 3b, item 6: the control-character claim. One failed login whose username carries a newline
followed by a complete forged sshd line (with a different source, 6.6.6.6). If sshd wrote the newline as
is, the log would hold a second "Failed password ... from 6.6.6.6" line, and the detection would count a
source that never connected. Shown: the tool's run, the victim journal's MESSAGE field as JSON (a real
newline is "\\n" inside the JSON string, a backslash followed by n is "\\\\n"), Splunk's _raw, and the
detection's rex on it. usage: s3b-newline-script.py REPO
"""
import datetime, json, os, subprocess, sys, time
repo = sys.argv[1]
here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, repo + "/tools/lab-session")
sys.path.insert(0, here)
import lab_session as L  # noqa: E402
import s1lib as S  # noqa: E402

FORGED = "Failed password for invalid user y from 6.6.6.6 port 22 ssh2"
USER = "nl-test\n" + FORGED
REX = ('| rex field=_raw "^Failed password for (?:invalid user )?(?<user>.*) from (?<src>\\S+) port '
       '(?<src_port>\\d+) ssh2\\s*$"')
now = lambda: datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")  # noqa: E731

print(f"== newline-in-username test at {now()}")
print(f"username sent (Python repr): {USER!r}")
t0 = time.time()
p = subprocess.run([repo + "/tools/lab-attack/lab-attack", "ssh-fail", "--attempts", "1", "--user", USER],
                   capture_output=True, text=True)
print(f"\n-- lab-attack exit {p.returncode}")
print((p.stdout + p.stderr).rstrip())
if p.returncode != 0:
    sys.exit("tool failed: test not run")

print("\n-- victim journal, sshd entries since the run, MESSAGE field as JSON")
since = datetime.datetime.fromtimestamp(t0 - 5).strftime("%Y-%m-%d %H:%M:%S")
time.sleep(2)
code, out = L.guest_exec("m1-victim", f"journalctl -u ssh.service --since '{since}' -o json --no-pager "
                         "| python3 -c 'import json,sys\nfor l in sys.stdin:\n  m=json.loads(l).get(\"MESSAGE\")\n"
                         "  print(json.dumps(m))'", timeout=30)
print(f"(exit {code})")
print(out.rstrip())
code, out = L.guest_exec("m1-victim", f"journalctl -u ssh.service --since '{since}' -o short-iso --no-pager",
                         timeout=30)
print("\n-- the same entries as journalctl prints them (short-iso)")
print(out.rstrip())

print("\n-- Splunk lab_victim: events since the run that mention nl-test or 6.6.6.6")
earliest = str(int(t0) - 5)
rows = []
for _ in range(30):
    rows = S.search('index=lab_victim sourcetype="lab:victim:sshd" ("nl-test" OR "6.6.6.6") '
                    f'{REX} | table _time _raw user src src_port', earliest=earliest, latest="now")
    if any("Failed password" in r.get("_raw", "") for r in rows):
        break
    time.sleep(2)
for r in rows:
    raw = r.get("_raw", "")
    print(f"  _time {r.get('_time')}  lines in _raw: {len(raw.splitlines())}  real newline chars: {raw.count(chr(10))}")
    print(f"  _raw as JSON: {json.dumps(raw)}")
    print(f"  rex: user={json.dumps(r.get('user'))} src={r.get('src')} src_port={r.get('src_port')}")
rows2 = S.search(f'index=lab_victim sourcetype="lab:victim:sshd" "Failed password" {REX} | stats count by src',
                 earliest=earliest, latest="now")
print("\n-- detection's rex over every Failed password since the run: count by src")
for r in rows2:
    print(f"  src={r.get('src')} count={r.get('count')}")
print(f"\n== done at {now()}")
