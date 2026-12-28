"""lab-attack: generate benign attack telemetry in the M1/M2 lab, for the user to validate a Splunk detection.

ssh-fail: N SSH password logins from m1-attacker to the victim (10.77.20.10) with a wrong password, as a
user that does not exist by default, so no real account is touched. The attempts run on the attacker through
UTM's guest agent (no network path from the Mac to the guests). Each produces an sshd "Failed password" line
that reaches Splunk's lab_victim through the victim's forwarder.

Safety and scope:
- The target is the lab victim, 10.77.20.10, and nothing else. There is no option to change it, and the
  driver refuses any other address.
- `lab-session check` runs first; the attempts do not run if it fails.
- Nothing is changed on Splunk, the firewall or the victim: this only makes failed logins and reads its own
  side. The wrong password is random, so it cannot authenticate.

The method is the one proven in M2 session 1 (L1a): OpenSSH with password auth only and the wrong password fed
through SSH_ASKPASS. The username is sent with `-l`, so it reaches sshd unchanged, spaces included (verified).
"""
import argparse
import base64
import datetime
import json
import os
import secrets
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, os.pardir, "lab-session"))
sys.path.insert(0, os.path.join(HERE, os.pardir))
import lab_session as L  # noqa: E402

ATTACKER = "m1-attacker"
VICTIM_IP = "10.77.20.10"  # m1-victim's lab NIC; the only target this tool ever uses
SSH_PORT = 22

# The attacker-side driver. Stdlib only. Reads one JSON config file (argv[1]); writes one JSON result file.
# Delivered to the attacker as-is (base64), so nothing here is interpolated by the Mac side.
DRIVER = r'''
import datetime, json, os, shutil, socket, subprocess, sys, tempfile, time

cfg = json.load(open(sys.argv[1]))
attempts = int(cfg["attempts"]); user = cfg["user"]; interval = float(cfg["interval"])
victim = cfg["victim"]; wrong = cfg["wrong_password"]; runid = cfg["runid"]
out_path = "/tmp/lab-attack-%s.json" % runid

def finish(obj):
    tmp = out_path + ".tmp"
    with open(tmp, "w") as fh:
        json.dump(obj, fh)
    os.replace(tmp, out_path)

# Hardcoded scope: only ever the lab victim.
if victim != "10.77.20.10":
    finish({"error": "refusing target %r: this tool only targets the lab victim 10.77.20.10" % victim})
    sys.exit(2)

d = tempfile.mkdtemp(prefix="labatk-")
askpass = os.path.join(d, "askpass")
with open(askpass, "w") as fh:
    fh.write("#!/bin/sh\n")
    fh.write("printf '%s\\n' \"$LAB_WRONG_PW\"\n")
os.chmod(askpass, 0o700)
env = dict(os.environ, SSH_ASKPASS=askpass, SSH_ASKPASS_REQUIRE="force", DISPLAY="none", LAB_WRONG_PW=wrong)

def target_hex(ip, port):
    packed = socket.inet_aton(ip)
    return "%s:%04X" % ("".join("%02X" % b for b in reversed(packed)), port)

TARGET = target_hex(victim, 22)

def local_ports():
    found = set()
    try:
        lines = open("/proc/net/tcp").read().splitlines()[1:]
    except OSError:
        return found
    for line in lines:
        f = line.split()
        if len(f) > 3 and f[2].upper() == TARGET:
            try:
                found.add(int(f[1].split(":")[1], 16))
            except (IndexError, ValueError):
                pass
    return found

OPTS = ["-o", "BatchMode=no", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
        "-o", "PubkeyAuthentication=no", "-o", "PreferredAuthentications=password",
        "-o", "NumberOfPasswordPrompts=1", "-o", "ConnectTimeout=5", "-o", "LogLevel=ERROR"]

no_client = subprocess.call(["sh", "-c", "command -v ssh >/dev/null"]) != 0
if no_client:
    shutil.rmtree(d, ignore_errors=True)
    finish({"error": "no ssh client on the attacker"})
    sys.exit(9)

start = datetime.datetime.now(datetime.timezone.utc)
rows = []
for i in range(1, attempts + 1):
    # Ports already present (e.g. a prior attempt's socket lingering in TIME_WAIT) are not this
    # attempt's. Snapshot them just before connecting and count only ports that appear after.
    baseline = local_ports()
    p = subprocess.Popen(["ssh"] + OPTS + ["-l", user, victim, "true"], env=env,
                         stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    seen = set()
    while p.poll() is None:
        seen |= local_ports() - baseline
        time.sleep(0.01)
    seen |= local_ports() - baseline
    err = (p.stderr.read() or b"").decode("utf-8", "replace").strip()
    rows.append({"attempt": i, "source_ports": sorted(seen), "ssh_exit": p.returncode, "stderr": err[:200]})
    if i < attempts:
        time.sleep(interval)
end = datetime.datetime.now(datetime.timezone.utc)
shutil.rmtree(d, ignore_errors=True)

finish({"runid": runid, "victim": victim, "user": user, "attempts": attempts, "interval": interval,
        "start_utc": start.strftime("%Y-%m-%dT%H:%M:%S.%fZ"), "end_utc": end.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        "rows": rows,
        "source_ports": sorted({pt for r in rows for pt in r["source_ports"]}),
        "attempts_without_a_captured_port": [r["attempt"] for r in rows if not r["source_ports"]]})
'''


def random_absent_user():
    """A username that does not exist on the victim: a fixed prefix plus random hex."""
    return "nouser-" + secrets.token_hex(4)


def run_ssh_fail(attempts, user, interval):
    if user is None:
        user = random_absent_user()
    runid = secrets.token_hex(6)
    cfg = {"attempts": attempts, "user": user, "interval": interval, "victim": VICTIM_IP,
           "wrong_password": "not-the-password-" + secrets.token_hex(6), "runid": runid}

    print(f"lab-attack ssh-fail: {attempts} failed SSH login(s) from {ATTACKER} to the victim {VICTIM_IP}:{SSH_PORT}")
    print(f"  user (not a real account unless you named one): {user!r}")
    print(f"  interval between attempts: {interval:g} s   wrong password: random")
    print("  target: the lab victim only; this tool has no option to target anything else")
    print()
    print("lab-session check (must pass before any attempt):")
    rc = L.check()
    print(f"check exit {rc}")
    if rc != 0:
        print("lab-attack: check failed; no attempt was made. Fix the lab (e.g. lab-session recover) and retry.")
        return 1

    drv = "/tmp/lab-attack-driver-%s.py" % runid
    cfgf = "/tmp/lab-attack-%s.cfg" % runid
    outf = "/tmp/lab-attack-%s.json" % runid
    logf = "/tmp/lab-attack-%s.log" % runid
    drv_b64 = base64.b64encode(DRIVER.encode()).decode()
    cfg_b64 = base64.b64encode(json.dumps(cfg).encode()).decode()
    launch = (f"cd /tmp && printf %s '{drv_b64}' | base64 -d > {drv} && "
              f"printf %s '{cfg_b64}' | base64 -d > {cfgf} && rm -f {outf} && "
              f"nohup python3 -I {drv} {cfgf} > {logf} 2>&1 < /dev/null & echo launched $!")
    code, out = L.guest_exec(ATTACKER, launch, timeout=30)
    if code != 0:
        print(f"lab-attack: could not launch the driver on {ATTACKER} (guest exit {code}): {out.strip()}")
        return 2
    print(f"\nrunning on {ATTACKER} ({out.strip()}) ...")

    budget = attempts * (interval + 6) + 20
    deadline = time.time() + budget
    result = None
    while time.time() < deadline:
        time.sleep(2)
        code, out = L.guest_exec(ATTACKER, f"cat {outf} 2>/dev/null", timeout=30)
        if out and out.strip():
            try:
                result = json.loads(out)
                break
            except ValueError:
                continue
    L.guest_exec(ATTACKER, f"rm -f {drv} {cfgf} {outf} {logf}", timeout=30)

    if result is None:
        print(f"lab-attack: no result within {budget:.0f} s. The attacker may still be running; check {logf} there.")
        return 2
    if "error" in result:
        print(f"lab-attack: the driver reported: {result['error']}")
        return 2

    ports = result["source_ports"]
    print("\n== result")
    print(f"start {result['start_utc']}   end {result['end_utc']}   (attacker clock, UTC)")
    print(f"attempts {result['attempts']}   user {result['user']!r}")
    print(f"source ports used ({len(ports)}): {', '.join(str(p) for p in ports) if ports else 'none captured'}")
    nonauth = sum(1 for r in result["rows"] if r["ssh_exit"] != 0)
    print(f"ssh exit non-zero (authentication rejected, as expected): {nonauth} of {result['attempts']}")
    missed = result["attempts_without_a_captured_port"]
    if missed:
        print(f"attempts whose source port was not captured from /proc (best-effort): {missed}")
    errs = sorted({r["stderr"] for r in result["rows"] if r["stderr"]})
    if errs:
        print("ssh messages:", "; ".join(e[:120] for e in errs[:3]))
    print("\nThe failed logins land in Splunk's lab_victim (sshd 'Failed password'). Validate the detection there.")
    return 0


def main():
    p = argparse.ArgumentParser(prog="lab-attack", description="Generate benign attack telemetry in the lab (the user runs this).")
    sub = p.add_subparsers(dest="cmd")
    s = sub.add_parser("ssh-fail", help="failed SSH logins from the attacker to the victim")
    s.add_argument("--attempts", type=int, required=True, help="number of failed logins (>=1)")
    s.add_argument("--user", default=None, help="username to try (default: a random name that does not exist); spaces allowed")
    s.add_argument("--interval", type=float, default=1.0, help="seconds between attempts (default 1.0, >=0)")
    args = p.parse_args()
    if args.cmd != "ssh-fail":
        p.print_help()
        return 2
    if args.attempts < 1:
        print("lab-attack: --attempts must be at least 1")
        return 2
    if args.interval < 0:
        print("lab-attack: --interval cannot be negative")
        return 2
    return run_ssh_fail(args.attempts, args.user, args.interval)


if __name__ == "__main__":
    sys.exit(main())
