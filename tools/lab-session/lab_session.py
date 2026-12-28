"""M1 lab session tool: start, check, recover, stop.

The Mac's clock is the reference. Every other clock in the lab is compared with it:

  FortiGate  read from the Date header of its login page: a labelled exception, "identity not
             verified, no secret sent" (see read_fgt_clock_unverified)
  guests     read through the QEMU guest agent (UTM "execute"). They have no time source and drift:
             start sets them from the Mac, and check corrects one that is 1 to 30 s off (printing
             the old offset); over 30 s check fails and leaves it alone
  Splunk     read inside its container (docker exec), i.e. the clock of Docker Desktop's Linux VM

Anything that sends a secret to the FortiGate must use tools/labtls.py (pinned, fails closed).

The tool holds no FortiGate credential. When the FortiGate must shut down (stop, or recover after
its clock drifted), it prints the console command, then waits for UTM to report the VM stopped.

Order: start brings up the VMs, then the relay, then Splunk. Both need 192.168.64.1, which exists only while
a UTM VM with Shared Network runs:
  - the relay (tools/lab-relay, M2 session 2) owns the firewall's syslog port 192.168.64.1:5514/udp and
    passes each message to Splunk on 127.0.0.1:5515/tcp;
  - Splunk's port 9997 (the victim's forwarder) is published on 192.168.64.1.
stop takes the relay down first (it hands its queue to Splunk), then Splunk, then the VMs.
check also checks the relay. It asks netstat for the Mac's UDP socket, not "docker port": Docker can list a
forward that has no socket (docs/m2/limits.md).
Splunk's admin password lives in the login Keychain only. It is generated there on the first start
and handed to docker compose in its environment, never on a command line or in a file.

usage: lab-session start | check | recover | stop | splunk-start | splunk-stop | relay-start | relay-stop
exit codes: 0 pass, 1 check failed, 2 something could not be reached or read
"""
import datetime
import email.utils
import http.client
import io
import json
import os
import re
import secrets
import signal
import ssl
import string
import subprocess
import sys
import tarfile
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import labtls  # noqa: E402  (tools/labtls.py: lab addresses; pinned TLS for anything secret)

TOLERANCE_S = 3.0
# The guests have no time source and drift (m1-victim: about +0.8 s per hour, step 6). start sets them
# from the Mac; check corrects a guest 1 to 30 s off and prints the old offset; over 30 s it fails.
GUEST_FIX_MIN_S = 1.0
GUEST_FIX_MAX_S = 30.0
FGT_NAME = "fgt.lab.internal"
FGT_HTTPS_PORT = 443
FGT_MAC = "5e:ea:87:46:ab:fe"  # port1, on the UTM shared network; its address comes from the Mac's DHCP
DHCP_LEASES = "/var/db/dhcpd_leases"
FGT_VM = "FortiGate-7.6.9"
GUESTS = ["m1-attacker", "m1-victim"]
STATE_DIR = os.path.expanduser("~/.lab-session")
CAFFEINATE_PID = os.path.join(STATE_DIR, "caffeinate.pid")
FGT_STARTED = os.path.join(STATE_DIR, "fgt-started")  # Mac time when this tool last started the FortiGate VM
# Containers of the M0 lab. They must be stopped while M1 runs (memory budget).
OLD_LAB = ["shuffle-backend", "shuffle-frontend", "shuffle-opensearch", "shuffle-orborus",
           "single-node-wazuh.manager-1", "single-node-wazuh.indexer-1",
           "single-node-wazuh.dashboard-1", "thehive", "tenzir-node"]

CONSOLE_STOP = "execute shutdown      (answer y)"

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SPLUNK_COMPOSE = os.path.join(REPO, "splunk", "compose.yml")
SPLUNK_CONTAINER = "m1-splunk"
SPLUNK_ETC_VOLUME = "m1-splunk_etc"  # compose project m1-splunk, volume "etc"
SPLUNK_NAME = "splunk.lab.internal"
SPLUNK_TLS_DIR = os.path.expanduser("~/VMs/lab-ca/issued/splunk.lab.internal")
SPLUNK_LICENCE_DIR = os.path.expanduser("~/VMs/splunk/licence")
LAB_ROOT_CRT = os.path.expanduser("~/VMs/lab-ca/root/root.crt")  # mounted for 9997's client certificates (M2)
SPLUNK_KC_SERVICE = "soar-lab-splunk-admin"
SPLUNK_KC_ACCOUNT = "admin"
SPLUNK_READY_S = 900  # first start under x86 emulation is slow
# M2 session 2: the firewall log relay (tools/lab-relay). Its pid and status files are written by the relay
# itself; lab-session appends its output to RELAY_LOG.
RELAY_PY = os.path.join(REPO, "tools", "lab-relay", "lab_relay.py")
RELAY_PORT = 5514
RELAY_TARGET = "127.0.0.1:5515"
RELAY_PID = os.path.join(STATE_DIR, "relay.pid")
RELAY_STATUS = os.path.join(STATE_DIR, "relay-status.json")
RELAY_LOG = os.path.join(STATE_DIR, "relay.log")
RELAY_STOP_S = 30  # the relay spends up to 10 s handing its queue to Splunk


def say(msg=""):
    print(msg, flush=True)


try:
    FGT_IP = labtls.lab_address(FGT_NAME)  # from tools/lab-hosts, the one place addresses are kept
    LAB_NET_IP = labtls.lab_address(SPLUNK_NAME)  # the Mac's side of UTM's Shared Network
except labtls.PinError as e:
    sys.exit(f"lab-session: {e}")


def dhcp_lease(mac):
    """The address the Mac's DHCP server last gave this MAC, or None."""
    want = [int(x, 16) for x in mac.split(":")]
    try:
        text = open(DHCP_LEASES).read()
    except OSError:
        return None
    for block in text.split("}"):
        fields = dict(line.strip().split("=", 1) for line in block.splitlines() if "=" in line)
        hw = fields.get("hw_address", "").split(",", 1)[-1]
        try:
            if [int(x, 16) for x in hw.split(":")] == want:  # the file drops leading zeros
                return fields.get("ip_address")
        except ValueError:
            continue
    return None


def explain_fgt_unreachable(prefix):
    say(f"{prefix}: the FortiGate does not answer at {FGT_IP}, the address of {FGT_NAME} in tools/lab-hosts.")
    lease = dhcp_lease(FGT_MAC)
    if lease and lease != FGT_IP:
        say(f"{prefix}: the Mac's DHCP server gave the FortiGate {lease} instead. port1 uses DHCP, so its")
        say(f"{prefix}: address changed. Fix: put {lease} on the {FGT_NAME} line in tools/lab-hosts, then")
        say(f"{prefix}: run start again. No certificate reissue is needed: scripts verify the name.")
    else:
        say(f"{prefix}: its DHCP lease says {lease or 'nothing'}. It may still be booting: look at its console.")


def utc(ts):
    return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime("%H:%M:%S.%f")[:-4]


# ---------------------------------------------------------------- UTM and the guest agent

def osa(script, *args, timeout=90):
    r = subprocess.run(["osascript", "-e", script, *args], capture_output=True, text=True, timeout=timeout)
    return r.returncode, (r.stdout + r.stderr).strip()


def vm_status(name):
    rc, out = osa('on run argv\ntell application "UTM" to return status of virtual machine (item 1 of argv)\nend run', name)
    return out if rc == 0 else "unknown"


def vm_start(name):
    return osa('on run argv\ntell application "UTM" to start virtual machine (item 1 of argv)\nend run', name)


GEXEC = '''on run argv
  tell application "UTM"
    set p to execute of (virtual machine (item 1 of argv)) at "/bin/sh" with arguments {"-c", item 2 of argv} with output capturing
    repeat 60 times
      set r to get result of p
      if exited of r then exit repeat
      delay 0.5
    end repeat
    return (exit code of r as text) & linefeed & (output text of r)
  end tell
end run'''


def guest_exec(vm, cmd, timeout=45):
    rc, out = osa(GEXEC, vm, cmd, timeout=timeout)
    if rc != 0:
        return None, out
    code, _, text = out.partition("\n")
    return int(code) if code.strip().lstrip("-").isdigit() else None, text


# ---------------------------------------------------------------- clock readings

FGT_CLOCK_LABEL = "identity not verified, no secret sent"


def read_fgt_clock_unverified():
    """The FortiGate's clock, from the Date header of its login page. Whole seconds: [t, t+1).

    LABELLED EXCEPTION (reviewer decision, step 4). On its evaluation licence the FortiGate has no
    stable HTTPS identity (new key and new internal CA about 30 s after every boot), so this one
    read does not verify who answers. It is acceptable only because nothing secret is sent: one
    HEAD /login with no credentials, cookies or extra headers. The function takes no arguments, so
    nothing can be added to the request. The worst an impostor can do is lie about the time.
    Anything that carries a secret must use tools/labtls.py, which fails closed and never falls
    back to this function (tools/tests/test_secret_path.py proves both).
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # identity not verified: see the docstring
    t0 = time.time()
    c = http.client.HTTPSConnection(FGT_IP, FGT_HTTPS_PORT, timeout=5, context=ctx)
    try:
        c.request("HEAD", "/login")
        date = c.getresponse().getheader("Date")
    finally:
        c.close()
    t1 = time.time()
    if not date:
        raise RuntimeError("no Date header")
    fgt = email.utils.parsedate_to_datetime(date).timestamp() + 0.5
    return fgt, (t0 + t1) / 2


def read_guest(vm):
    t0 = time.time()
    code, out = guest_exec(vm, "date -u +%s.%N")
    t1 = time.time()
    if code != 0:
        raise RuntimeError(out or "guest agent did not answer")
    # The guest agent round trip is slow, so the reading is compared with the middle of it.
    return float(out.strip()), (t0 + t1) / 2, t1 - t0


def read_splunk_clock():
    t0 = time.time()
    r = subprocess.run(["docker", "exec", SPLUNK_CONTAINER, "date", "-u", "+%s.%N"],
                       capture_output=True, text=True, timeout=30)
    t1 = time.time()
    if r.returncode != 0:
        raise RuntimeError((r.stderr or r.stdout).strip().splitlines()[-1] if (r.stderr or r.stdout).strip()
                           else f"docker exec failed (exit {r.returncode})")
    return float(r.stdout.strip()), (t0 + t1) / 2, t1 - t0


def set_guest_clock(vm):
    """Set a guest's clock to the Mac's through the guest agent. Returns the exit code of date -s."""
    code, _ = guest_exec(vm, f"date -u -s @{time.time():.3f}")
    return code


def check(quiet=False):
    """Compare every clock with the Mac. Returns 0 (all within tolerance), 1 (some off), 2 (unreadable).

    A guest 1 to 30 s off is corrected from the Mac and reported with its old offset; over 30 s it fails.
    """
    rows, failed, unreadable = [], [], []
    try:
        fgt, mac = read_fgt_clock_unverified()
        rows.append(("FortiGate", fgt - mac, f"HTTPS Date header, 1 s resolution; {FGT_CLOCK_LABEL}"))
    except Exception as e:  # noqa: BLE001 - report any failure to read
        unreadable.append(("FortiGate", str(e)))
    for vm in GUESTS:
        try:
            g, mac, rtt = read_guest(vm)
            off = g - mac
            if abs(off) > GUEST_FIX_MAX_S:
                # far off: something else is wrong (a resumed VM, say). Do not paper over it.
                rows.append((vm, off, f"guest agent, round trip {rtt:.1f} s; over {GUEST_FIX_MAX_S:.0f} s, NOT corrected"))
            elif abs(off) >= GUEST_FIX_MIN_S:
                # The guests have no time source and drift (victim about +0.8 s per hour): correct and say so.
                code = set_guest_clock(vm)
                g2, mac2, rtt2 = read_guest(vm)
                rows.append((vm, g2 - mac2, f"guest agent, round trip {rtt2:.1f} s; CORRECTED, was {off:+.1f} s"
                                            + ("" if code == 0 else f" (date -s exit {code})")))
            else:
                rows.append((vm, off, f"guest agent, round trip {rtt:.1f} s"))
        except Exception as e:  # noqa: BLE001
            unreadable.append((vm, str(e)))
    try:
        s, mac, rtt = read_splunk_clock()
        rows.append(("Splunk", s - mac, f"container clock (Docker Desktop VM), docker exec round trip {rtt:.1f} s"))
    except Exception as e:  # noqa: BLE001
        unreadable.append(("Splunk", str(e)))
    if not quiet:
        say(f"check at Mac {utc(time.time())} UTC, tolerance {TOLERANCE_S:.0f} s")
        for name, off, how in rows:
            mark = "ok  " if abs(off) <= TOLERANCE_S else "FAIL"
            if mark == "FAIL":
                failed.append(name)
            say(f"  {mark} {name:<11} {off:+10.1f} s   ({how})")
        for name, err in unreadable:
            say(f"  ???? {name:<11} unreadable: {err}")
    else:
        failed = [n for n, off, _ in rows if abs(off) > TOLERANCE_S]
    relay_ok = True
    if not quiet:
        relay_ok, text = relay_check()
        say(f"  {'ok  ' if relay_ok else 'FAIL'} {'relay':<11} {text}")
    if unreadable:
        if not quiet:
            say("RESULT: cannot read " + ", ".join(n for n, _ in unreadable))
        return 2
    if failed:
        if not quiet:
            say("RESULT: FAIL - clock off: " + ", ".join(failed) + "   (run: lab-session recover)")
        return 1
    if not relay_ok:
        say(f"RESULT: FAIL - relay   (run: lab-session relay-start; its log: {RELAY_LOG})")
        return 1
    if not quiet:
        say("RESULT: pass")
    return 0


# ---------------------------------------------------------------- recover

def recover():
    """FortiGate off: restart it. Guests off: set their clock through the guest agent.

    The restart replaces the NTP toggle (ntpsync disable/enable), which was measured at 20 s for a
    10 h offset but about 7 min for a 2 min offset (K2b). A fresh boot reads the right time from
    the virtual RTC before NTP runs (K3), whatever caused the drift.
    """
    try:
        fgt, mac = read_fgt_clock_unverified()
        fgt_off = fgt - mac
    except Exception as e:  # noqa: BLE001
        say(f"recover: FortiGate clock unreadable ({e}); is it running? Try: lab-session stop, then start")
        return 2
    if abs(fgt_off) <= TOLERANCE_S:
        say(f"recover: FortiGate within tolerance ({fgt_off:+.1f} s), nothing to do")
    else:
        say(f"recover: FortiGate off by {fgt_off:+.1f} s; restarting it (a fresh boot takes the right time)")
        if not fgt_shutdown("recover"):
            return 2
        rc, out = start_fgt_vm()
        say(f"recover: {FGT_VM} starting" + ("" if rc == 0 else f" - FAILED: {out}"))
        if rc != 0 or not wait_ready("recover", [FGT_VM]):
            return 2
    for vm in GUESTS:
        try:
            g, mac, _ = read_guest(vm)
        except Exception as e:  # noqa: BLE001
            say(f"recover: {vm} unreadable ({e})")
            continue
        if abs(g - mac) <= TOLERANCE_S:
            say(f"recover: {vm} within tolerance ({g - mac:+.1f} s), nothing to do")
            continue
        code, out = guest_exec(vm, f"date -u -s @{time.time():.3f}")
        say(f"recover: {vm} was off {g - mac:+.1f} s; set through the guest agent (exit {code})")
    try:
        s, mac, _ = read_splunk_clock()
        if abs(s - mac) <= TOLERANCE_S:
            say(f"recover: Splunk within tolerance ({s - mac:+.1f} s), nothing to do")
        else:
            say(f"recover: Splunk is off {s - mac:+.1f} s. Its clock is Docker Desktop's Linux VM: quit and")
            say("recover: restart Docker Desktop, then run lab-session splunk-start (not done automatically)")
    except Exception as e:  # noqa: BLE001
        say(f"recover: Splunk clock unreadable ({e})")
    say()
    return check()


# ---------------------------------------------------------------- Splunk (container m1-splunk)

def docker_ok():
    return subprocess.run(["docker", "info"], capture_output=True).returncode == 0


def lab_net_interface():
    """The Mac interface that carries LAB_NET_IP (UTM's Shared Network), or None."""
    out = subprocess.run(["ifconfig"], capture_output=True, text=True).stdout
    iface = None
    for line in out.splitlines():
        if line and not line[0].isspace():
            iface = line.split(":", 1)[0]
        elif line.strip().startswith(f"inet {LAB_NET_IP} "):
            return iface
    return None


def splunk_volume_exists():
    return subprocess.run(["docker", "volume", "inspect", SPLUNK_ETC_VOLUME], capture_output=True).returncode == 0


def kc_read(service, account):
    r = subprocess.run(["security", "find-generic-password", "-s", service, "-a", account, "-w"],
                       capture_output=True, text=True)
    return r.stdout.rstrip("\n") if r.returncode == 0 else None


def splunk_password(prefix):
    """The admin password from the login Keychain. Generated there on the very first start (no volume
    yet). Never printed. Returns None (and explains) if it cannot be had safely."""
    pw = kc_read(SPLUNK_KC_SERVICE, SPLUNK_KC_ACCOUNT)
    if pw:
        return pw
    if splunk_volume_exists():
        say(f"{prefix}: Splunk's volume {SPLUNK_ETC_VOLUME} exists but the Keychain has no {SPLUNK_KC_SERVICE} item.")
        say(f"{prefix}: The volume keeps the old admin password, so a new one would not match. Not started.")
        return None
    # letters and digits only: the image passes it through a shell command (splunk hash-passwd)
    pw = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(32))
    # on the stdin of "security -i", so it is never on a command line; its output is not shown
    subprocess.run(["security", "-i"], capture_output=True, text=True,
                   input=f"add-generic-password -a {SPLUNK_KC_ACCOUNT} -s {SPLUNK_KC_SERVICE} "
                         f"-l {SPLUNK_KC_SERVICE} -w {pw}\n")
    if kc_read(SPLUNK_KC_SERVICE, SPLUNK_KC_ACCOUNT) != pw:
        say(f"{prefix}: could not store the generated password in the Keychain. Not started.")
        return None
    say(f"{prefix}: generated Splunk's admin password into the login Keychain "
        f"(item {SPLUNK_KC_SERVICE}, account {SPLUNK_KC_ACCOUNT}); not shown")
    return pw


def splunk_state():
    r = subprocess.run(["docker", "inspect", "-f", "{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{end}}",
                        SPLUNK_CONTAINER], capture_output=True, text=True)
    return r.stdout.strip() if r.returncode == 0 else "absent"


def splunk_start(prefix="splunk-start"):
    if not docker_ok():
        say(f"{prefix}: Docker is not running. Start Docker Desktop, then run lab-session splunk-start.")
        return 2
    iface = lab_net_interface()
    if not iface:
        say(f"{prefix}: Splunk NOT started: {LAB_NET_IP} ({SPLUNK_NAME}) is not on this Mac.")
        say(f"{prefix}: UTM creates that address when a VM with Shared Network runs, and Splunk's port")
        say(f"{prefix}: 9997 is published on it. Start the VMs first: lab-session start.")
        return 2
    missing = [f for f in ("bundle.pem", "cert.pem", "key.pem") if not os.path.exists(os.path.join(SPLUNK_TLS_DIR, f))]
    if missing:
        say(f"{prefix}: missing in {SPLUNK_TLS_DIR}: {', '.join(missing)} "
            f"(bundle.pem: tools/lab-ca/lab-ca bundle {SPLUNK_NAME}). Not started.")
        return 2
    if not os.path.exists(LAB_ROOT_CRT):
        say(f"{prefix}: missing {LAB_ROOT_CRT} (the lab root; Splunk checks client certificates on 9997 against it). Not started.")
        return 2
    os.makedirs(SPLUNK_LICENCE_DIR, mode=0o700, exist_ok=True)
    pw = splunk_password(prefix)
    if not pw:
        return 2
    env = dict(os.environ, SPLUNK_PASSWORD=pw)  # only in the environment of docker compose
    say(f"{prefix}: {LAB_NET_IP} is on {iface}; docker compose up -d ({SPLUNK_COMPOSE})")
    t0 = time.time()
    r = subprocess.run(["docker", "compose", "-f", SPLUNK_COMPOSE, "up", "-d"], env=env,
                       capture_output=True, text=True)
    del env, pw
    for line in (r.stdout + r.stderr).strip().splitlines():
        say(f"{prefix}:   {line}")
    if r.returncode != 0:
        say(f"{prefix}: docker compose failed (exit {r.returncode})")
        return 2
    last = None
    while time.time() - t0 < SPLUNK_READY_S:
        st = splunk_state()
        if st != last:
            say(f"{prefix}: {SPLUNK_CONTAINER} {st} (+{time.time() - t0:.0f} s)")
            last = st
        if st == "running healthy":
            return 0
        if not st.startswith("running"):
            say(f"{prefix}: {SPLUNK_CONTAINER} is not running; see: docker logs {SPLUNK_CONTAINER}")
            return 2
        time.sleep(10)
    say(f"{prefix}: not healthy after {SPLUNK_READY_S // 60} minutes; see: docker logs {SPLUNK_CONTAINER}")
    return 2


def splunk_stop(prefix="splunk-stop"):
    if not docker_ok():
        say(f"{prefix}: Docker is not running; Splunk is not running either")
        return 0
    if not splunk_state().startswith("running"):
        say(f"{prefix}: {SPLUNK_CONTAINER} is not running ({splunk_state()})")
        return 0
    offset = splunkd_log_size()
    t0 = time.time()
    # stop, not down: the container and its volumes stay. Waits up to stop_grace_period for a clean stop.
    r = subprocess.run(["docker", "compose", "-f", SPLUNK_COMPOSE, "stop"], capture_output=True, text=True)
    took = time.time() - t0
    code = subprocess.run(["docker", "inspect", "-f", "{{.State.ExitCode}}", SPLUNK_CONTAINER],
                          capture_output=True, text=True).stdout.strip()
    # Judge the stop by splunkd's own log line, not by the exit code: the image's entrypoint traps SIGTERM,
    # runs "splunk stop", and then exits 143 (128 + SIGTERM) even when Splunk shut down cleanly.
    done = re.findall(r"Shutdown complete in ([0-9.]+) seconds", splunkd_log_since(offset))
    state = splunk_state()
    say(f"{prefix}: {SPLUNK_CONTAINER} {state} after {took:.0f} s; "
        + (f"splunkd.log: \"Shutdown complete in {done[-1]} seconds\"" if done
           else "splunkd.log has NO \"Shutdown complete\" line for this stop")
        + f" (container exit code {code}; 143 is the image's normal code after a stop signal)"
        + ("" if r.returncode == 0 else f"; docker compose stop failed: {(r.stderr or r.stdout).strip()}"))
    return 0 if (done and not state.startswith("running")) else 2


SPLUNKD_LOG = "/opt/splunk/var/log/splunk/splunkd.log"


def splunkd_log_size():
    """Size of splunkd.log while the container runs, so that a stop is judged only by lines written after it.
    As the splunk user: the image's default exec user (ansible) cannot read the log folder, and without the size a
    stop was judged by the whole log, so an old "Shutdown complete" line passed a splunkd that had already died."""
    r = subprocess.run(["docker", "exec", "-u", "splunk", SPLUNK_CONTAINER, "stat", "-c", "%s", SPLUNKD_LOG],
                       capture_output=True, text=True)
    return int(r.stdout) if r.returncode == 0 and r.stdout.strip().isdigit() else None


def splunkd_log_since(offset):
    """splunkd.log from offset on, read from the stopped container (docker cp also reads its volumes)."""
    r = subprocess.run(["docker", "cp", f"{SPLUNK_CONTAINER}:{SPLUNKD_LOG}", "-"], capture_output=True)
    if r.returncode != 0:
        return ""
    try:
        with tarfile.open(fileobj=io.BytesIO(r.stdout)) as tf:
            data = tf.extractfile(tf.getmembers()[0]).read()
    except (tarfile.TarError, IndexError, AttributeError):
        return ""
    if offset is None or len(data) < offset:  # size unknown, or the log rotated during the stop
        offset = 0
    return data[offset:].decode(errors="replace")


# ---------------------------------------------------------------- the firewall log relay (M2 session 2)

def relay_pid():
    """The running relay's pid from its pid file, or None. The process must really be lab_relay.py (pids are reused)."""
    try:
        pid = int(open(RELAY_PID).read())
    except (OSError, ValueError):
        return None
    r = subprocess.run(["ps", "-p", str(pid), "-o", "command="], capture_output=True, text=True)
    return pid if r.returncode == 0 and "lab_relay.py" in r.stdout else None


def mac_udp_bound(ip, port):
    """True if the Mac has a UDP socket bound to ip:port. netstat lists every user's sockets."""
    out = subprocess.run(["netstat", "-an", "-p", "udp"], capture_output=True, text=True).stdout
    return any(len(p) > 3 and p[0].startswith("udp") and p[3] == f"{ip}.{port}"
               for p in (line.split() for line in out.splitlines()))


def udp_socket_pids(ip, port):
    """Pids that hold a UDP socket on ip:port (lsof sees only this user's processes, which includes the relay)."""
    out = subprocess.run(["lsof", "-nP", "-t", f"-iUDP@{ip}:{port}"], capture_output=True, text=True).stdout
    return sorted(int(x) for x in out.split() if x.isdigit())


def relay_status():
    try:
        return json.load(open(RELAY_STATUS))
    except (OSError, ValueError):
        return None


def relay_summary(st):
    k = st.get("counters", {})
    return (f"from {', '.join(st.get('allow', []))}: accepted {k.get('accepted')}, forwarded {k.get('forwarded_lines')}, "
            f"queued {st.get('queue_lines')}; dropped: other senders {k.get('dropped_source')}, "
            f"queue full {k.get('dropped_queue_full')}")


def tail(path, n):
    try:
        return open(path, errors="replace").read().splitlines()[-n:]
    except OSError:
        return []


def relay_start(prefix="relay-start"):
    pid = relay_pid()
    if pid:
        say(f"{prefix}: relay already running (pid {pid})")
        return 0
    if not lab_net_interface():
        say(f"{prefix}: relay NOT started: {LAB_NET_IP} is not on this Mac (UTM creates it when a VM with Shared")
        say(f"{prefix}: Network runs). Start the VMs first: lab-session start.")
        return 2
    if mac_udp_bound(LAB_NET_IP, RELAY_PORT):
        owners = udp_socket_pids(LAB_NET_IP, RELAY_PORT)
        say(f"{prefix}: relay NOT started: something already holds {LAB_NET_IP}:{RELAY_PORT}/udp "
            f"(pids {owners or 'not visible to this user'}). A Splunk container created from an older compose")
        say(f"{prefix}: file that still publishes 5514/udp would: lab-session splunk-stop, then splunk-start.")
        return 2
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    with open(RELAY_LOG, "a") as logf:
        p = subprocess.Popen([sys.executable, "-I", RELAY_PY, "run"], stdin=subprocess.DEVNULL, stdout=logf,
                             stderr=subprocess.STDOUT, start_new_session=True)
    end = time.time() + 5
    while time.time() < end and p.poll() is None:
        if relay_pid() == p.pid and mac_udp_bound(LAB_NET_IP, RELAY_PORT):
            say(f"{prefix}: relay running (pid {p.pid}): {LAB_NET_IP}:{RELAY_PORT}/udp, only from {FGT_IP}, "
                f"-> Splunk {RELAY_TARGET}/tcp; log {RELAY_LOG}")
            return 0
        time.sleep(0.2)
    code = p.poll()
    if code is None:
        p.terminate()
    say(f"{prefix}: relay did not start" + (f" (exit {code})" if code is not None else "") + f"; end of {RELAY_LOG}:")
    for line in tail(RELAY_LOG, 5):
        say(f"    {line}")
    return 2


def relay_stop(prefix="relay-stop"):
    pid = relay_pid()
    if not pid:
        say(f"{prefix}: relay is not running")
        return 0
    os.kill(pid, signal.SIGTERM)  # the relay hands its queue to Splunk (up to 10 s), then exits
    end = time.time() + RELAY_STOP_S
    while time.time() < end and relay_pid() == pid:
        time.sleep(0.2)
    if relay_pid() == pid:
        say(f"{prefix}: relay (pid {pid}) STILL RUNNING after {RELAY_STOP_S} s; see {RELAY_LOG}")
        return 2
    st = relay_status()
    left = st.get("queue_lines") if st else None
    say(f"{prefix}: relay stopped (pid {pid}); " + (relay_summary(st) + f"; left in queue (lost) {left}" if st else "no status file"))
    return 0


def relay_check(wait_s=15):
    """(ok, text). ok: the relay runs; the Mac has a UDP socket on LAB_NET_IP:5514 and it is the relay's; the
    relay's status file is fresh; nothing is stuck in its queue. A queue that is waiting for Splunk (just
    started, say) gets up to wait_s to empty."""
    pid = relay_pid()
    if not pid:
        return False, "not running"
    if not mac_udp_bound(LAB_NET_IP, RELAY_PORT):
        return False, f"pid {pid} runs, but the Mac has NO UDP socket on {LAB_NET_IP}:{RELAY_PORT} (netstat)"
    owners = udp_socket_pids(LAB_NET_IP, RELAY_PORT)
    if pid not in owners:
        return False, f"the UDP socket on {LAB_NET_IP}:{RELAY_PORT} is not the relay's (holders: {owners or 'not visible'})"
    end = time.time() + wait_s
    while True:
        st = relay_status()
        fresh = bool(st) and st.get("pid") == pid and time.time() - st.get("written_epoch", 0) < 10
        stuck = fresh and st.get("queue_lines", 0) > 0 and str(st.get("state", "")).startswith("waiting")
        if (fresh and not stuck) or time.time() >= end:
            break
        time.sleep(1)
    if not fresh:
        return False, f"pid {pid}: status file missing or stale ({RELAY_STATUS})"
    text = (f"pid {pid}; UDP {LAB_NET_IP}:{RELAY_PORT} is its socket (netstat, lsof); " + relay_summary(st)
            + f"; state {st.get('state')}")
    if stuck:
        return False, text + f"; last error: {st.get('last_error')}"
    return True, text


# ---------------------------------------------------------------- start / stop

def old_lab_running():
    r = subprocess.run(["docker", "ps", "--format", "{{.Names}}"], capture_output=True, text=True)
    if r.returncode != 0:
        return None
    running = set(r.stdout.split())
    return sorted(running & set(OLD_LAB))


def caffeinate_on():
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    if os.path.exists(CAFFEINATE_PID):
        try:
            os.kill(int(open(CAFFEINATE_PID).read()), 0)
            return "already on"
        except (OSError, ValueError):
            pass
    p = subprocess.Popen(["caffeinate", "-dims"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         start_new_session=True)
    open(CAFFEINATE_PID, "w").write(str(p.pid))
    return f"on (pid {p.pid})"


def caffeinate_off():
    try:
        pid = int(open(CAFFEINATE_PID).read())
        os.kill(pid, signal.SIGTERM)
        os.remove(CAFFEINATE_PID)
        return f"released (pid {pid})"
    except (OSError, ValueError):
        return "was not running"


def start():
    old = old_lab_running()
    if old is None:
        say("start: cannot query Docker; continuing")
    elif old:
        say("start: STOP the M0 lab first (docker stop, never down -v): " + ", ".join(old))
        return 2
    else:
        say("start: M0 lab containers are stopped")
    say("start: keep the Mac awake: " + caffeinate_on())
    for vm in [FGT_VM] + GUESTS:
        st = vm_status(vm)
        if st == "started":
            say(f"start: {vm} already running")
        else:
            rc, out = start_fgt_vm() if vm == FGT_VM else vm_start(vm)
            say(f"start: {vm} starting" + ("" if rc == 0 else f" - FAILED: {out}"))
    if not wait_ready("start", [FGT_VM] + GUESTS):
        return 2
    for vm in GUESTS:  # no time source in the guests: set them from the Mac at every start
        try:
            g, mac, _ = read_guest(vm)
            was = f"was {g - mac:+.1f} s"
        except Exception as e:  # noqa: BLE001
            was = f"old value unreadable: {e}"
        code = set_guest_clock(vm)
        say(f"start: {vm} clock set from the Mac ({was})" + ("" if code == 0 else f" - date -s exit {code}"))
    # the relay before Splunk: it queues the firewall's logs until Splunk's input listens
    if relay_start("start") != 0:
        return 2
    if splunk_start("start") != 0:
        return 2
    say()
    return check()


def start_fgt_vm():
    """Start the FortiGate VM and remember when, for the key-settled wait in wait_ready."""
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    started = time.time()
    rc, out = vm_start(FGT_VM)
    if rc == 0:
        with open(FGT_STARTED, "w") as f:
            f.write(f"{started:.3f}\n")
    return rc, out


def fgt_started_at():
    try:
        return float(open(FGT_STARTED).read())
    except (OSError, ValueError):
        return None


def wait_fgt_key_settled(prefix):
    """"It answered" is not "it is ready": the FortiGate replaces its HTTPS certificate and key about
    30 s after every boot. Wait until the certificate's valid-from is after the VM start, or 60 s
    after the start, so that anything reading the key afterwards (a pin, in step 5) sees the final one."""
    started = fgt_started_at()
    if started is None:
        say(f"{prefix}: FortiGate start time unknown (not started by this tool); key-settled wait skipped")
        return True
    try:
        _, why = labtls.wait_key_settled(FGT_NAME, started)
    except OSError as e:
        say(f"{prefix}: FortiGate certificate could not be read ({e})")
        return False
    say(f"{prefix}: FortiGate key settled: {why}")
    return True


def wait_ready(prefix, vms, seconds=240):
    """Wait until the FortiGate answers on HTTPS (and its key has settled) and each guest's agent answers."""
    deadline = time.time() + seconds
    pending = set(vms)
    while pending and time.time() < deadline:
        time.sleep(5)
        if FGT_VM in pending:
            try:
                read_fgt_clock_unverified()
                say(f"{prefix}: FortiGate answers on HTTPS ({FGT_CLOCK_LABEL})")
                if not wait_fgt_key_settled(prefix):
                    return False
                pending.discard(FGT_VM)
            except Exception:  # noqa: BLE001
                pass
        for vm in [v for v in GUESTS if v in pending]:
            code, _ = guest_exec(vm, "true", timeout=20)
            if code == 0:
                pending.discard(vm)
                say(f"{prefix}: {vm} guest agent answers")
    if pending:
        say(f"{prefix}: not ready after {seconds // 60} minutes: " + ", ".join(sorted(pending)))
        if FGT_VM in pending:
            explain_fgt_unreachable(prefix)
        return False
    return True


def wait_stopped(vm, seconds):
    end = time.time() + seconds
    while time.time() < end:
        if vm_status(vm) == "stopped":
            return True
        time.sleep(3)
    return False


def fgt_shutdown(prefix):
    """Ask for the console shutdown. Returns True once UTM reports the FortiGate stopped."""
    say(f"{prefix}: type this on the FortiGate console:")
    say("    " + CONSOLE_STOP)
    say(f"{prefix}: waiting up to 5 minutes for the FortiGate to power off")
    stopped = wait_stopped(FGT_VM, 300)
    say(f"{prefix}: FortiGate " + ("stopped" if stopped else "STILL RUNNING - stop it, then rerun"))
    return stopped


def stop():
    # the relay first, while Splunk can still take its queue. The firewall's logs from here until its
    # shutdown are not collected.
    if relay_stop("stop") != 0:
        say("stop: the relay did not stop; Splunk and the VMs left running")
        return 2
    if splunk_stop("stop") != 0:
        say("stop: Splunk did not stop cleanly; VMs left running. Look at: docker logs m1-splunk")
        return 2
    if vm_status(FGT_VM) != "started":
        say(f"stop: {FGT_VM} is not running")
    elif not fgt_shutdown("stop"):
        return 2
    for vm in GUESTS:
        if vm_status(vm) != "started":
            say(f"stop: {vm} is not running")
            continue
        guest_exec(vm, "systemctl poweroff", timeout=20)
        say(f"stop: {vm} " + ("stopped" if wait_stopped(vm, 120) else "STILL RUNNING after 2 minutes"))
    say("stop: keep-awake (caffeinate) " + caffeinate_off())
    return 0


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    actions = {"start": start, "check": check, "recover": recover, "stop": stop,
               "splunk-start": splunk_start, "splunk-stop": splunk_stop,
               "relay-start": relay_start, "relay-stop": relay_stop}
    if cmd not in actions:
        say(__doc__)
        return 2
    return actions[cmd]()


if __name__ == "__main__":
    sys.exit(main())
