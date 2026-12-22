"""M1 step 5 follow-up to the first test run (read-only; no writes).

F1 What the token can see in the endpoints it can read: field names only. For fields that look
   secret, only a class (empty / masked / ENC / PEM / other + length), never the value.
F2 lab-ro: the "get" probes again, with the ssh client's post-quantum warning removed. The first run
   counted those 3 warning lines and labelled short refusals "READABLE, 6 lines" (a test-script error).
F3 lab-ro: "?" in an interactive session (pty), as the brief asks. Over a non-interactive command
   FortiOS did not process "?". Paging prompts are answered with a space.
The token is read from the Keychain only after the session pin, used only in the Authorization header.
"""
import json, os, pty, re, select, signal, subprocess, sys, tempfile, time, urllib.parse

REPO = "~/Learning SOAR with hands-on labs/soar-home-lab"
sys.path.insert(0, os.path.join(REPO, "tools"))
import labtls, lab_token

NAME = "fgt.lab.internal"
SECRETISH = re.compile(r"pass|psk|secret|private|key|token|auth", re.I)


def classify(v):
    if v in ("", None, [], {}):
        return "empty"
    s = json.dumps(v) if not isinstance(v, str) else v
    if "-----BEGIN" in s:
        return f"PEM block (len {len(s)})"
    if s.startswith("ENC "):
        return "ENC (encrypted)"
    if set(s) <= {"*"}:
        return "masked"
    return f"other (len {len(s)})"


def api_get(pins, path):
    token = lab_token.read("current")
    conn = labtls.PinnedHTTPSConnection(NAME, pins=pins, timeout=15)
    try:
        conn.request("GET", "/api/v2/" + path, headers={"Authorization": "Bearer " + token})
        resp = conn.getresponse()
        raw = resp.read()
    finally:
        conn.close()
        del token
    return resp.status, json.loads(raw)


pins, info = labtls.session_pin(NAME)
print(f"session pin via SSH anchor: {info['fingerprint'][:23]}... valid from {info['valid_from']}")

print("\n=== F1 what the token sees (field names; secret-looking fields as a class only)")
for path, label in (("cmdb/system/interface", "name"), ("cmdb/vpn.certificate/local", "name"),
                    ("monitor/system/status", None), ("monitor/license/status", None),
                    ("cmdb/firewall/vip", "name"), ("cmdb/firewall.service/custom", None)):
    st, js = api_get(pins, path)
    res = js.get("results")
    rows = res if isinstance(res, list) else [res] if isinstance(res, dict) else []
    fields = []
    for row in rows:
        for k in row:
            if k not in fields:
                fields.append(k)
    print(f"  GET /api/v2/{path} -> HTTP {st}, {len(rows)} entries, {len(fields)} distinct fields")
    if label:
        print(f"    entries: {', '.join(str(r.get(label)) for r in rows)[:300]}")
    print(f"    fields: {', '.join(fields)[:1500]}")
    secretish = [k for k in fields if SECRETISH.search(k)]
    for k in secretish:
        classes = {}
        for row in rows:
            if k in row:
                c = classify(row[k]).split(" (len")[0]
                classes[c] = classes.get(c, 0) + 1
        print(f"    {k}: {classes}")

print("\n=== F2 lab-ro get probes (ssh client warning lines removed)")
WARN = re.compile(r"^\*\* ")
PROMPT_ONLY = re.compile(r"^\S+ \$\s*$")
REFUSAL = re.compile(r"Command fail|parse error|Unknown action|permission|denied|not allowed", re.I)
for cmd in ("get system status", "get system admin", "get system api-user", "get system accprofile",
            "get system interface", "get system global", "get firewall policy", "get firewall address",
            "get vpn certificate local", "get vpn certificate local Fortinet_GUI_Server",
            "get vpn certificate local details Fortinet_SSL", "get vpn certificate ca",
            "get router info routing-table all", "get log memory filter", "get system performance status"):
    r = labtls.ssh_run(NAME, cmd)
    lines = [labtls._redact(l) for l in (r.stdout + r.stderr).replace("\r", "").splitlines()]
    lines = [l for l in lines if l.strip() and not WARN.match(l) and not PROMPT_ONLY.match(l)]
    lines = [re.sub(r"^\S+ \$ ", "", l) for l in lines]
    if len(lines) <= 3 and any(REFUSAL.search(l) for l in lines):
        print(f"  $ {cmd:50} refused: {' | '.join(lines)}")
        continue
    attrs, flagged = [], {}
    for l in lines:
        m = re.match(r"\s*([A-Za-z][\w\-. ]{0,40}?)\s*:\s*(.*)$", l)
        if not m:
            continue
        a = m[1].strip()
        if a not in attrs:
            attrs.append(a)
        if SECRETISH.search(a) or "-----BEGIN" in l:
            c = classify(m[2].strip()).split(" (len")[0]
            flagged.setdefault(a, {}).setdefault(c, 0)
            flagged[a][c] += 1
    heads = [l.strip() for l in lines if l.strip().startswith("== [")]
    print(f"  $ {cmd:50} READABLE: {len(lines)} lines, {len(heads)} entries; attributes: {', '.join(attrs)[:400]}")
    if flagged:
        print(f"      secret-looking attributes: {flagged}")

print("\n=== F3 lab-ro interactive '?' (pty; same strict host-key options as labtls.ssh_run)")
host_key = labtls.load_ssh_host_keys()[NAME]
with tempfile.TemporaryDirectory(prefix="f3-") as d:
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
    for keys in (b"?", b"\n", b"get ?", b"\x15\n"):  # \x15 = Ctrl-U, clears the rest of the line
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
text = out.decode(errors="replace")
text = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", text).replace("\r", "")
text = re.sub(r".\x08", "", text)
if "Host key verification failed" in text:
    sys.exit("F3: host key verification failed; stopped")
for l in labtls._redact(text).splitlines():
    if l.strip() and not WARN.match(l.strip()):
        print(f"    {l.rstrip()}")
