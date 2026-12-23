"""M1 step 5 follow-up 2 (read-only).
F4 For each table the token could read: how many entries carry q_limited_permission, and its values.
   Values of other fields are not read out.
F5 lab-ro interactive: "get vpn ?" and "get ztna ?" (what get reaches beyond the certificate).
"""
import json, os, pty, re, select, signal, sys, tempfile

REPO = "~/Learning SOAR with hands-on labs/soar-home-lab"
sys.path.insert(0, os.path.join(REPO, "tools"))
import labtls, lab_token

NAME = "fgt.lab.internal"
pins, info = labtls.session_pin(NAME)
print(f"session pin via SSH anchor: {info['fingerprint'][:23]}... valid from {info['valid_from']}")

print("\n=== F4 q_limited_permission on the readable tables")
for path in ("cmdb/firewall/address", "cmdb/firewall/addrgrp", "cmdb/firewall/address6",
             "cmdb/firewall/multicast-address", "cmdb/firewall.service/custom", "cmdb/firewall.service/group",
             "cmdb/system/interface", "cmdb/vpn.certificate/local"):
    token = lab_token.read("current")
    conn = labtls.PinnedHTTPSConnection(NAME, pins=pins, timeout=15)
    try:
        conn.request("GET", "/api/v2/" + path, headers={"Authorization": "Bearer " + token})
        resp = conn.getresponse()
        js = json.loads(resp.read())
    finally:
        conn.close()
        del token
    rows = js.get("results") or []
    vals = {}
    for r in rows:
        v = str(r.get("q_limited_permission", "(absent)"))
        vals[v] = vals.get(v, 0) + 1
    print(f"  {path:32} HTTP {resp.status}, {len(rows)} entries; q_limited_permission: {vals}")

print("\n=== F5 lab-ro interactive: get vpn ? / get ztna ?")
host_key = labtls.load_ssh_host_keys()[NAME]
with tempfile.TemporaryDirectory(prefix="f5-") as d:
    known = os.path.join(d, "known_hosts")
    with open(known, "w") as fh:
        fh.write(f"{NAME} {host_key}\n")
    cmd = ["/usr/bin/ssh", "-F", "/dev/null", "-tt", "-i", labtls.LAB_RO_KEY,
           "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "BatchMode=yes",
           "-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no",
           "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={known}",
           "-o", "GlobalKnownHostsFile=/dev/null", "-o", "UpdateHostKeys=no", "-o", "CheckHostIP=no",
           "-o", f"HostKeyAlias={NAME}", "-o", f"HostKeyAlgorithms={host_key.split()[0]}",
           "-o", "ConnectTimeout=5", f"{labtls.LAB_RO_USER}@{labtls.lab_address(NAME)}"]
    pid, fd = pty.fork()
    if pid == 0:
        os.execv(cmd[0], cmd)
    out = bytearray()

    def pump(quiet):
        while True:
            ready, _, _ = select.select([fd], [], [], quiet)
            if not ready:
                return True
            try:
                chunk = os.read(fd, 4096)
            except OSError:
                return False
            if not chunk:
                return False
            out.extend(chunk)
            if b"--More--" in chunk:
                os.write(fd, b" ")

    alive = pump(6)
    for keys in (b"get vpn ?", b"\x15\n", b"get vpn certificate ?", b"\x15\n", b"get ztna ?", b"\x15\n"):
        if not alive:
            break
        os.write(fd, keys)
        alive = pump(3)
    if alive:
        os.write(fd, b"exit\n")
        pump(3)
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    os.waitpid(pid, 0)
text = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", out.decode(errors="replace")).replace("\r", "")
text = re.sub(r".\x08", "", text)
if "Host key verification failed" in text:
    sys.exit("F5: host key verification failed; stopped")
for l in labtls._redact(text).splitlines():
    if l.strip() and not l.strip().startswith("** "):
        print(f"    {l.rstrip()}")
