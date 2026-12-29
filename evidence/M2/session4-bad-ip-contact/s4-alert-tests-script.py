"""M2 session 4 alert tests, run from m1-victim (the user verifies the triggered alerts in Splunk):
  A1  nc -zv -w 3 203.0.113.66 443   (listed in lab_bad_ips)
  A2  the same, two minutes after A1 started
  A3  nc -zv -w 3 198.51.100.99 443  (not listed)
Changes nothing: no install, no alert/firewall/repo change. If nc is missing on the victim, stops.
Timestamps: the victim's own UTC clock just before and after each nc (lab-session check keeps it within
3 s of the Mac), and the Mac's. usage: s4-alert-tests-script.py REPO
"""
import datetime, os, sys, time
repo = sys.argv[1]
sys.path.insert(0, repo + "/tools/lab-session")
import lab_session as L  # noqa: E402

VM = "m1-victim"
mac = lambda: datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"  # noqa: E731


def checked(label):
    print(f"\n-- lab-session check before {label} (Mac {mac()})")
    rc = L.check()
    if rc != 0:
        sys.exit(f"check failed (exit {rc}): {label} not run")


def attempt(label, ip):
    cmd = ("date -u +%Y-%m-%dT%H:%M:%S.%3NZ; nc -zv -w 3 " + ip + " 443 2>&1; echo \"nc exit $?\"; "
           "date -u +%Y-%m-%dT%H:%M:%S.%3NZ")
    m0 = mac()
    code, out = L.guest_exec(VM, cmd, timeout=30)
    m1 = mac()
    lines = (out or "").strip().splitlines()
    start, end = (lines[0], lines[-1]) if len(lines) >= 2 else ("?", "?")
    body = lines[1:-1]
    print(f"\n== {label}: nc -zv -w 3 {ip} 443  (from {VM})")
    print(f"   victim UTC start {start}   end {end}")
    print(f"   Mac    UTC start {m0}   end {m1}   (guest-agent exit {code})")
    for b in body:
        print(f"   | {b}")
    return start


print(f"== M2 session 4 alert tests, Mac {mac()}")
code, out = L.guest_exec(VM, "command -v nc && readlink -f \"$(command -v nc)\"", timeout=30)
print(f"nc on {VM}: {out.strip() if code == 0 else 'NOT FOUND'}")
if code != 0:
    sys.exit("nc is not installed on the victim; nothing installed, nothing run")

checked("A1")
t1 = time.time()
attempt("A1", "203.0.113.66")
# the M2 rule: check before each test; done early so A2 still starts two minutes after A1
time.sleep(max(0, t1 + 95 - time.time()))
checked("A2")
time.sleep(max(0, t1 + 120 - time.time()))
attempt("A2", "203.0.113.66")
checked("A3")
attempt("A3", "198.51.100.99")
print(f"\n== done, Mac {mac()}")
