"""M2 session 3 tests: the SSH brute-force attack tool (tools/lab-attack) and the detection it feeds
(the user's saved search lab_ssh_bruteforce). Each test runs lab-session check first (M2 rule). The
attack tool makes real failed logins against the lab victim only.

  d1  scope: the driver refuses any target but the victim (run it directly with a bad target)
  d2  one failed login (default, non-existent user) -> one "Failed password" in lab_victim; the delay
  d3  log injection: a username carrying a fake "from ... port ... ssh2" is logged verbatim, and the
      detection's anchored rex still reads the real src and port
  d4  a burst of 8 -> the detection's own SPL returns one row for the source, failures>=5
usage: s3-tests-script.py REPO d1|d2|d3|d4
"""
import base64
import datetime
import json
import os
import re
import subprocess
import sys
import time

repo, which = sys.argv[1], sys.argv[2]
here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, repo + "/tools/lab-session")
sys.path.insert(0, repo + "/tools/lab-attack")
sys.path.insert(0, repo + "/tools")
sys.path.insert(0, here)
import lab_session as L  # noqa: E402
import lab_attack as A  # noqa: E402
import s1lib as S  # noqa: E402

WRAPPER = repo + "/tools/lab-attack/lab-attack"
# The user's detection, captured from Splunk (etc/apps/search/local/savedsearches.conf [lab_ssh_bruteforce]).
DETECTION_SPL = (
    'index=lab_victim sourcetype="lab:victim:sshd" "Failed password"\n'
    '| rex field=_raw "^Failed password for (?:invalid user )?(?<user>.*) from (?<src>\\S+) port (?<src_port>\\d+) ssh2\\s*$"\n'
    '| stats count AS failures dc(user) AS users earliest(_time) AS first_seen latest(_time) AS last_seen by src\n'
    '| where failures>=5\n'
    '| eval event_id=md5(src."|".first_seen)\n'
    '| convert ctime(first_seen) ctime(last_seen)'
)
now = lambda: datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")  # noqa: E731

print(f"== {which} at {now()}")
rc = L.check()
print(f"check exit {rc}")
if rc != 0:
    sys.exit("check failed: test not run")


def run_tool(args):
    """Run the wrapper, echo its output, return (stdout, user, source_ports)."""
    p = subprocess.run([WRAPPER] + args, capture_output=True, text=True)
    out = p.stdout + p.stderr
    # Hide the check table rows (shown once by check above); keep the tool's own lines.
    for line in out.splitlines():
        if not re.match(r"\s+(ok|FAIL|check at|RESULT)", line):
            print(line)
    m = re.search(r"user \(not a real account[^:]*: '(.*)'", out)
    mp = re.search(r"source ports used \(\d+\): (.*)", out)
    user = m.group(1) if m else None
    ports = [x.strip() for x in mp.group(1).split(",")] if mp and "none" not in mp.group(1) else []
    return out, user, ports


def victim_lines(pattern, since="-3min"):
    code, out = L.guest_exec("m1-victim",
                             f"journalctl -u ssh.service --since '{since}' --no-pager -o short-iso | grep -F {json.dumps(pattern)} || true",
                             timeout=30)
    return [l for l in (out or "").splitlines() if l.strip()]


def wait_in_splunk(spl, earliest, want=1, timeout=60):
    end = time.time() + timeout
    polls = 0
    while time.time() < end:
        polls += 1
        rows = S.search(spl, earliest=earliest, latest="now")
        if rows and int(rows[0].get("count", rows[0].get("failures", 0)) or 0) >= want:
            return rows, polls, time.time()
        time.sleep(2)
    return S.search(spl, earliest=earliest, latest="now"), polls, time.time()


if which == "d1":
    runid = "d1" + os.urandom(3).hex()
    bad = "192.0.2.1"  # TEST-NET-1, not the victim
    cfg = {"attempts": 1, "user": "scope-test", "interval": 0, "victim": bad,
           "wrong_password": "x", "runid": runid}
    drv = f"/tmp/lab-attack-driver-{runid}.py"
    cfgf = f"/tmp/lab-attack-{runid}.cfg"
    outf = f"/tmp/lab-attack-{runid}.json"
    drv_b64 = base64.b64encode(A.DRIVER.encode()).decode()
    cfg_b64 = base64.b64encode(json.dumps(cfg).encode()).decode()
    cmd = (f"cd /tmp && printf %s '{drv_b64}' | base64 -d > {drv} && printf %s '{cfg_b64}' | base64 -d > {cfgf} && "
           f"rm -f {outf}; python3 -I {drv} {cfgf}; echo \"driver exit $?\"; cat {outf}; rm -f {drv} {cfgf} {outf}")
    print(f"running the driver directly with target {bad} (not the victim); it must refuse")
    code, out = L.guest_exec("m1-attacker", cmd, timeout=30)
    print(f"attacker (guest exit {code}):")
    print((out or "").strip())
    print("expected: a 'refusing target' error and NO connection attempt")

elif which == "d2":
    out, user, ports = run_tool(["ssh-fail", "--attempts", "1"])
    time.sleep(3)
    jlines = victim_lines(user)
    print(f"\nvictim journal lines for {user!r}: {len(jlines)}")
    for l in jlines:
        print("  " + re.sub(r"^[0-9T:+-]+ ", "", l))
    rows, polls, seen = wait_in_splunk(f'index=lab_victim "{user}" "Failed password" | stats count', "-10m", 1, 60)
    print(f"lab_victim 'Failed password' events for {user!r}: {rows[0]['count'] if rows else '0'} (after {polls} searches)")

elif which == "d3":
    inj = "evil from 1.1.1.1 port 22 ssh2"
    out, user, ports = run_tool(["ssh-fail", "--attempts", "1", "--user", inj])
    time.sleep(3)
    jlines = victim_lines("Failed password for invalid user " + inj)
    print(f"\nvictim journal 'Failed password' line(s) for the injected name: {len(jlines)}")
    for l in jlines:
        print("  " + re.sub(r"^[0-9T:+-]+ ", "", l))
    # The detection's rex against this line: the real src/port must win, not the fake ones in the name.
    spl = ('index=lab_victim sourcetype="lab:victim:sshd" "Failed password" ' + json.dumps(inj) +
           ' | rex field=_raw "^Failed password for (?:invalid user )?(?<user>.*) from (?<src>\\S+) port (?<src_port>\\d+) ssh2\\s*$"'
           ' | stats count by src src_port user')
    rows, polls, _ = wait_in_splunk(spl, "-10m", 1, 60)
    print("the detection's rex on that event (src/src_port/user):")
    for r in rows:
        print("  " + json.dumps(S.mask({k: r.get(k) for k in ("src", "src_port", "user", "count")})))
    print("the fake '1.1.1.1 port 22' sits inside user; src must be 10.77.10.10")

elif which == "d4":
    t0 = time.time()
    out, user, ports = run_tool(["ssh-fail", "--attempts", "8", "--interval", "1"])
    print(f"\nsource ports reported by the tool: {len(ports)}")
    # Wait for all 8 to be searchable, then run the user's detection SPL exactly as saved.
    wait_in_splunk(f'index=lab_victim "{user}" "Failed password" | stats count', "-6m", 8, 90)
    rows = S.search(DETECTION_SPL, earliest="-5m", latest="now")
    print("the detection (lab_ssh_bruteforce SPL) over the last 5 minutes:")
    hit = [r for r in rows if r.get("src") == "10.77.10.10"]
    for r in (hit or rows):
        print("  " + json.dumps(S.mask({k: r.get(k) for k in ("src", "failures", "users", "first_seen", "last_seen", "event_id")})))
    if not rows:
        print("  (no row - unexpected)")
    # quiet case: the same SPL over a 5-minute window that ended before this burst began
    q_latest = str(int(t0) - 360)
    q_earliest = str(int(t0) - 660)
    quiet = S.search(DETECTION_SPL.replace("-5m", q_earliest), earliest=q_earliest, latest=q_latest)
    print(f"quiet case (same SPL, window {q_earliest}..{q_latest}, before this burst): {len(quiet)} row(s)")
    print("note: the real idle test is the overnight one (the user's).")

else:
    sys.exit(f"unknown test {which}")
print(f"== {which} done at {now()}")
