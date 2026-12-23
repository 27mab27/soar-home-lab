"""M1 step 5, preparation tests that need no FortiGate account (run before the user's console visit).

P1 lab-pins parsing: no HTTPS pin; one SSH host key for fgt.lab.internal, equal to the Mac's first-use
   record in ~/.ssh/known_hosts (2026-12-07) and to what the FortiGate presents now.
P2 lab-token refuses 'set' and 'delete' without a terminal; 'status' never shows a value.
P3 wrong SSH host key: session_pin stops at the key exchange. No login attempt (ssh -v shows no
   public key offered), no HTTPS connection, no pin.
P4 no SSH host key in lab-pins: refused before connecting.
Nothing secret exists yet; no token is used.
"""
import os, re, shutil, subprocess, sys, tempfile

REPO = "~/Learning SOAR with hands-on labs/soar-home-lab"
TOOLS = os.path.join(REPO, "tools")
sys.path.insert(0, TOOLS)
import labtls

NAME = "fgt.lab.internal"
results = {}


def fp_of(line):
    with tempfile.NamedTemporaryFile("w", suffix=".pub", delete=False) as fh:
        fh.write(line + "\n")
    try:
        return subprocess.run(["ssh-keygen", "-lf", fh.name], capture_output=True, text=True).stdout.split()[1]
    finally:
        os.unlink(fh.name)


# P1
print("=== P1 lab-pins parsing and the SSH anchor")
pins, hostkeys = labtls.load_pins(), labtls.load_ssh_host_keys()
anchor = hostkeys.get(NAME, "")
kh_first_use = subprocess.run(["ssh-keygen", "-F", "192.168.64.4", "-f", os.path.expanduser("~/.ssh/known_hosts")],
                              capture_output=True, text=True).stdout
first_use = [l.split(None, 1)[1] for l in kh_first_use.splitlines() if " ssh-ed25519 " in l]
scan = subprocess.run(["ssh-keyscan", "-t", "ed25519", "-T", "5", labtls.lab_address(NAME)],
                      capture_output=True, text=True).stdout
# ssh-keyscan also prints a "# host:22 SSH-2.0-..." comment line; take only the key line
# (first run of this script compared the comment line by mistake and reported P1 FAIL)
keylines = [l.split(None, 1)[1].strip() for l in scan.splitlines() if l and not l.startswith("#")]
now = keylines[0] if len(keylines) == 1 else ""
print(f"  HTTPS pins: {pins or '(none)'}")
print(f"  ssh-host-key {NAME}: {fp_of(anchor) if anchor else '(none)'}")
print(f"  first use (~/.ssh/known_hosts, 2026-12-07): {fp_of(first_use[0]) if first_use else '(none)'}")
print(f"  presented now (ssh-keyscan):                {fp_of(now) if now else '(none)'}")
results["P1"] = (pins == {} and bool(anchor) and first_use == [anchor] and now == anchor)
print(f"[P1] {'PASS' if results['P1'] else 'FAIL'}")

# P2
print("=== P2 lab-token without a terminal")
lt = os.path.join(TOOLS, "lab-token")
for args in (["set", "old"], ["set", "current"], ["delete", "old"]):
    r = subprocess.run([lt] + args, stdin=subprocess.DEVNULL, capture_output=True, text=True)
    print(f"  lab-token {' '.join(args)} </dev/null -> exit {r.returncode}: {r.stderr.strip()}")
    results[f"P2 {' '.join(args)} refused"] = r.returncode == 2 and "needs a terminal" in r.stderr
r = subprocess.run([lt, "status"], stdin=subprocess.DEVNULL, capture_output=True, text=True)
print(f"  lab-token status -> exit {r.returncode}:\n{r.stdout.rstrip()}")
results["P2 status"] = r.returncode == 0 and "empty" in r.stdout
print(f"[P2] {'PASS' if all(v for k, v in results.items() if k.startswith('P2')) else 'FAIL'}")

# P3
print("=== P3 wrong SSH host key")
work = tempfile.mkdtemp(prefix="p3-")
calls = {"https": 0}
real_presented, real_pinned = labtls.presented_certificate, labtls.pinned_socket
labtls.presented_certificate = lambda *a, **k: (calls.__setitem__("https", calls["https"] + 1), real_presented(*a, **k))[1]
labtls.pinned_socket = lambda *a, **k: (calls.__setitem__("https", calls["https"] + 1), real_pinned(*a, **k))[1]
try:
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", os.path.join(work, "impostor")], check=True)
    wrong = " ".join(open(os.path.join(work, "impostor.pub")).read().split()[:2])
    wrong_pins = os.path.join(work, "lab-pins")
    with open(wrong_pins, "w") as fh:
        fh.write(f"{NAME} ssh-host-key {wrong}\n")
    saved, labtls.PINS_FILE = labtls.PINS_FILE, wrong_pins
    try:
        labtls.session_pin(NAME)
        print("[P3] FAIL: session_pin returned a pin with a wrong host key")
        results["P3"] = False
    except labtls.PinError as e:
        print(f"  PinError: {str(e).splitlines()[0]}")
        # the same ssh options, verbose, to show where it stopped
        known = os.path.join(work, "known_hosts")
        with open(known, "w") as fh:
            fh.write(f"{NAME} {wrong}\n")
        v = subprocess.run(["/usr/bin/ssh", "-v", "-F", "/dev/null", "-T", "-i", labtls.LAB_RO_KEY,
                            "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "BatchMode=yes",
                            "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={known}",
                            "-o", "GlobalKnownHostsFile=/dev/null", "-o", "UpdateHostKeys=no",
                            "-o", "CheckHostIP=no", "-o", f"HostKeyAlias={NAME}",
                            "-o", "HostKeyAlgorithms=ssh-ed25519", "-o", "ConnectTimeout=5",
                            f"lab-ro@{labtls.lab_address(NAME)}", "true"],
                           capture_output=True, text=True, timeout=30)
        err = v.stderr
        offered = bool(re.search(r"Offering public key|Authentications that can continue|SSH2_MSG_SERVICE_ACCEPT", err))
        stopped = "Host key verification failed" in err
        print(f"  ssh -v: 'Host key verification failed' present: {stopped}; "
              f"user authentication started (key offered / service accept): {offered}; exit {v.returncode}")
        print(f"  HTTPS connections opened by session_pin: {calls['https']}")
        results["P3"] = stopped and not offered and calls["https"] == 0 and "Assume an impostor" in str(e)
        print(f"[P3] {'PASS' if results['P3'] else 'FAIL'}")
    finally:
        labtls.PINS_FILE = saved
finally:
    labtls.presented_certificate, labtls.pinned_socket = real_presented, real_pinned
    shutil.rmtree(work)

# P4
print("=== P4 no SSH host key in lab-pins")
empty = tempfile.NamedTemporaryFile("w", delete=False)
empty.write("# nothing\n")
empty.close()
saved, labtls.PINS_FILE = labtls.PINS_FILE, empty.name
try:
    labtls.session_pin(NAME)
    results["P4"] = False
    print("[P4] FAIL")
except labtls.PinError as e:
    results["P4"] = "no ssh-host-key" in str(e)
    print(f"  PinError: {e}")
    print(f"[P4] {'PASS' if results['P4'] else 'FAIL'}")
finally:
    labtls.PINS_FILE = saved
    os.unlink(empty.name)

print("temporary files removed: " + str(not os.path.exists(work) and not os.path.exists(empty.name)))
print("summary: " + ", ".join(f"{k} {'PASS' if v else 'FAIL'}" for k, v in results.items()))
sys.exit(0 if all(results.values()) else 1)
