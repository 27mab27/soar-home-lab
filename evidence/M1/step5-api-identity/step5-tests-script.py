"""M1 step 5 tests T1, T2a-T2f (reviewer brief). Run after the user's console visit.

Rules kept by this script:
- The token is read from the Keychain (tools/lab_token.py) only after the session pin is set, and
  goes only into the Authorization header of a labtls pinned connection. Never printed, logged,
  written to a file or put in a URL. Response bodies are never printed: only status codes, counts,
  object names and the specific fields a test needs.
- lab-session check runs first; the script refuses to run if it fails (M2 rule).
- Writes: T2a creates and deletes its own test objects; T2c changes one comment and reverts it.
  T2b write probes target entries that do not exist (or an attribute that does not exist), so they
  change nothing even if a permission were wrongly granted.
- A refusal in a positive test stops the script (reviewer: stop and report).
"""
import json, os, re, subprocess, sys, urllib.parse

REPO = "~/Learning SOAR with hands-on labs/soar-home-lab"
TOOLS = os.path.join(REPO, "tools")
sys.path.insert(0, TOOLS)
import labtls, lab_token

NAME = "fgt.lab.internal"
results = {}
stats = {"https": 0, "token_reads": 0}


def mark(key, ok, note=""):
    results[key] = ok
    print(f"[{key}] {'PASS' if ok else 'FAIL'}{': ' + note if note else ''}")


def stop(msg):
    print(f"STOP: {msg}")
    summary()
    sys.exit(1)


def summary():
    print("\nsummary: " + ", ".join(f"{k} {'PASS' if v else 'FAIL'}" for k, v in results.items()))


# count HTTPS connections and token reads, to prove what happens before a token is sent
_real_pinned, _real_presented, _real_read = labtls.pinned_socket, labtls.presented_certificate, lab_token.read


def _count_pinned(*a, **k):
    stats["https"] += 1
    return _real_pinned(*a, **k)


def _count_presented(*a, **k):
    stats["https"] += 1
    return _real_presented(*a, **k)


def _count_read(slot):
    stats["token_reads"] += 1
    return _real_read(slot)


labtls.pinned_socket, labtls.presented_certificate, lab_token.read = _count_pinned, _count_presented, _count_read


class Api:
    """FortiOS REST calls over a pinned connection. The token never leaves this method."""

    def __init__(self, pins):
        self.pins = pins

    def call(self, method, path, slot="current", body=None, query=None):
        url = "/api/v2/" + path + ("?" + urllib.parse.urlencode(query) if query else "")
        token = lab_token.read(slot)
        if token in url:
            raise RuntimeError("token would be in the URL; refused")
        headers = {"Authorization": "Bearer " + token, "Accept": "application/json"}
        data = None
        if body is not None:
            data = json.dumps(body)
            headers["Content-Type"] = "application/json"
        conn = labtls.PinnedHTTPSConnection(NAME, pins=self.pins, timeout=15)
        try:
            conn.request(method, url, body=data, headers=headers)
            resp = conn.getresponse()
            raw = resp.read()
        finally:
            conn.close()
            del token, headers
        try:
            js = json.loads(raw)
        except ValueError:
            js = None
        return resp.status, js


def results_of(js):
    r = (js or {}).get("results")
    return r if isinstance(r, list) else ([r] if isinstance(r, dict) else [])


def chain(slot, method, path, **kw):
    """The full chain: SSH anchor -> fingerprint -> pinned HTTPS -> token."""
    pins, info = labtls.session_pin(NAME)
    return pins, info, Api(pins).call(method, path, slot=slot, **kw)


# ---------------------------------------------------------------- 0. check first
print("=== 0. lab-session check (the script refuses to run if it fails)")
r = subprocess.run([os.path.join(TOOLS, "lab-session", "lab-session"), "check"], capture_output=True, text=True)
print(r.stdout.rstrip())
if r.returncode != 0:
    stop("check failed")

# ---------------------------------------------------------------- T1
print("\n=== T1 full chain: SSH anchor -> fingerprint -> pinned HTTPS -> API call")
stats.update(https=0, token_reads=0)
pins, info = labtls.session_pin(NAME)  # the same steps as chain(), split to measure the order
https_before, reads_before = stats["https"], stats["token_reads"]
print(f"  SSH host key matched lab-pins; lab-ro read {labtls.GUI_CERT} {info['fingerprint']} (valid from {info['valid_from']})")
print(f"  HTTPS certificate had the same fingerprint; session pin (memory only) {pins[NAME]}")
print(f"  measured after the pin, before the API call: HTTPS connections {https_before} (certificate read, "
      f"nothing sent), token reads {reads_before}")
st, js = Api(pins).call("GET", "cmdb/firewall/address", slot="current", query={"format": "name"})
print(f"  API call: HTTPS connections {stats['https'] - https_before} (pinned), token reads {stats['token_reads'] - reads_before}")
with _real_pinned(NAME, pins=pins) as t:
    print(f"  pinned TLS: {t.version()}, {t.cipher()[0]}")
names = [o.get("name") for o in results_of(js)]
print(f"  GET /api/v2/cmdb/firewall/address?format=name -> HTTP {st}; {len(names)} objects: {', '.join(names)}")
mark("T1 chain", st == 200 and len(names) > 0 and reads_before == 0)
if st != 200:
    stop(f"the API call through the chain was refused (HTTP {st})")

print("  T1-neg: wrong SSH host key (temporary lab-pins with an impostor key)")
import shutil, tempfile
work = tempfile.mkdtemp(prefix="t1neg-")
try:
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", os.path.join(work, "impostor")], check=True)
    wrong = " ".join(open(os.path.join(work, "impostor.pub")).read().split()[:2])
    with open(os.path.join(work, "lab-pins"), "w") as fh:
        fh.write(f"{NAME} ssh-host-key {wrong}\n")
    saved, labtls.PINS_FILE = labtls.PINS_FILE, os.path.join(work, "lab-pins")
    stats.update(https=0, token_reads=0)
    try:
        chain("current", "GET", "cmdb/firewall/address", query={"format": "name"})
        mark("T1 wrong host key stops", False, "the chain went through with a wrong host key")
    except labtls.PinError as e:
        print(f"    PinError: {str(e).splitlines()[0]}")
        print(f"    HTTPS connections: {stats['https']}; token reads from the Keychain: {stats['token_reads']}")
        mark("T1 wrong host key stops", stats["https"] == 0 and stats["token_reads"] == 0)
    finally:
        labtls.PINS_FILE = saved
finally:
    shutil.rmtree(work)

api = Api(pins)  # this session's pin, from the real chain above

# ---------------------------------------------------------------- T2a
print("\n=== T2a positive: test address 203.0.113.10/32 and a group containing it, then remove both")
A, G = "soar_t2a_host", "soar_t2a_grp"
for path in (f"cmdb/firewall/addrgrp/{G}", f"cmdb/firewall/address/{A}"):
    st, _ = api.call("GET", path)
    if st != 404:
        stop(f"{path} already exists or cannot be checked (HTTP {st}); not touching it")
created = []
try:
    st, js = api.call("POST", "cmdb/firewall/address",
                      body={"name": A, "type": "ipmask", "subnet": "203.0.113.10 255.255.255.255",
                            "comment": "M1 step 5 T2a test object, deleted by the test"})
    print(f"  POST address {A} -> HTTP {st}")
    if st != 200:
        stop(f"creating an address was refused (HTTP {st}, {(js or {}).get('error')})")
    created.append(f"cmdb/firewall/address/{A}")
    st, js = api.call("POST", "cmdb/firewall/addrgrp",
                      body={"name": G, "member": [{"name": A}], "comment": "M1 step 5 T2a test group, deleted by the test"})
    print(f"  POST addrgrp {G} (member {A}) -> HTTP {st}")
    if st != 200:
        stop(f"creating an address group was refused (HTTP {st}, {(js or {}).get('error')})")
    created.insert(0, f"cmdb/firewall/addrgrp/{G}")
    st1, js1 = api.call("GET", f"cmdb/firewall/address/{A}")
    st2, js2 = api.call("GET", f"cmdb/firewall/addrgrp/{G}")
    subnet = (results_of(js1) or [{}])[0].get("subnet")
    members = [m.get("name") for m in (results_of(js2) or [{}])[0].get("member", [])]
    print(f"  read back: address HTTP {st1} subnet {subnet}; group HTTP {st2} members {members}")
    ok_create = st1 == 200 and subnet == "203.0.113.10 255.255.255.255" and st2 == 200 and members == [A]
finally:
    for path in list(created):
        st, _ = api.call("DELETE", path)
        print(f"  DELETE {path} -> HTTP {st}")
        if st == 200:
            created.remove(path)
gone = [api.call("GET", p)[0] for p in (f"cmdb/firewall/addrgrp/{G}", f"cmdb/firewall/address/{A}")]
print(f"  after delete: group HTTP {gone[0]}, address HTTP {gone[1]} (404 = gone); left behind: {created or 'nothing'}")
mark("T2a create/read/delete", ok_create and gone == [404, 404] and not created)

# ---------------------------------------------------------------- T2b
print("\n=== T2b negative: firewall policy, system admin, system interface, system global (read and write)")
neg = [
    ("GET", "cmdb/firewall/policy", None),
    ("PUT", "cmdb/firewall/policy/9999", {"comments": "t2b probe"}),            # policy 9999 does not exist
    ("GET", "cmdb/system/admin", None),
    ("PUT", "cmdb/system/admin/t2b-no-such-admin", {"comments": "t2b probe"}),  # does not exist
    ("GET", "cmdb/system/interface", None),
    ("PUT", "cmdb/system/interface/t2b-no-such-if", {"description": "t2b probe"}),  # does not exist
    ("GET", "cmdb/system/global", None),
    ("PUT", "cmdb/system/global", {"t2b-no-such-attribute": "x"}),              # attribute does not exist
]
neg_ok = True
for method, path, body in neg:
    st, js = api.call(method, path, body=body)
    refused = st == 403
    neg_ok &= refused
    print(f"  {method:4} /api/v2/{path:42} -> HTTP {st} {'refused' if refused else 'NOT REFUSED'}")
mark("T2b out-of-scope refused", neg_ok, "all 403" if neg_ok else "see NOT REFUSED lines")

print("  what the token CAN read (GET only; status codes and counts, no contents):")
probe = ["cmdb/firewall/address", "cmdb/firewall/addrgrp", "cmdb/firewall/address6", "cmdb/firewall/addrgrp6",
         "cmdb/firewall/multicast-address", "cmdb/firewall.service/custom", "cmdb/firewall.service/group",
         "cmdb/firewall.schedule/recurring", "cmdb/firewall/policy", "cmdb/firewall/local-in-policy",
         "cmdb/firewall/vip", "cmdb/system/admin", "cmdb/system/api-user", "cmdb/system/accprofile",
         "cmdb/system/interface", "cmdb/system/global", "cmdb/system/dns", "cmdb/system/ntp",
         "cmdb/router/static", "cmdb/user/local", "cmdb/vpn.certificate/local", "cmdb/log.memory/filter",
         "cmdb/log.syslogd/setting", "monitor/system/status", "monitor/system/interface",
         "monitor/system/resource/usage", "monitor/firewall/policy", "monitor/firewall/address-fqdns",
         "monitor/license/status", "monitor/system/time", "log/memory/traffic/forward",
         "log/memory/event/system"]
readable = []
for path in probe:
    st, js = api.call("GET", path)
    n = len(results_of(js)) if st == 200 else "-"
    if st == 200:
        readable.append(path)
    print(f"    GET /api/v2/{path:38} -> HTTP {st}  results: {n}")
print(f"  readable: {', '.join(readable) or 'none'}")

# ---------------------------------------------------------------- T2c
print("\n=== T2c residual: change the comment on lab_victim_host, confirm, revert")
P = "cmdb/firewall/address/lab_victim_host"
st, js = api.call("GET", P)
if st != 200:
    stop(f"cannot read lab_victim_host (HTTP {st})")
orig = (results_of(js) or [{}])[0].get("comment", "")
print(f"  original comment: {orig!r}")
probe_comment = "M1 step 5 T2c residual test (reverted by the test)"
st_put, _ = api.call("PUT", P, body={"comment": probe_comment})
st_get, js = api.call("GET", P)
now = (results_of(js) or [{}])[0].get("comment", "")
print(f"  PUT new comment -> HTTP {st_put}; read back: {now!r}")
st_rev, _ = api.call("PUT", P, body={"comment": orig})
st_get2, js = api.call("GET", P)
back = (results_of(js) or [{}])[0].get("comment", "")
print(f"  PUT original back -> HTTP {st_rev}; read back: {back!r}; reverted: {back == orig}")
mark("T2c residual edit possible (limit) and reverted", st_put == 200 and now == probe_comment and back == orig)

# ---------------------------------------------------------------- T2d
print("\n=== T2d rotation: the old token must be refused, the current one must work")
st_old, _ = api.call("GET", "cmdb/firewall/address", slot="old", query={"format": "name"})
st_cur, _ = api.call("GET", "cmdb/firewall/address", slot="current", query={"format": "name"})
print(f"  old token     -> HTTP {st_old}")
print(f"  current token -> HTTP {st_cur}")
mark("T2d rotation", st_old == 401 and st_cur == 200)

# ---------------------------------------------------------------- T2e
print("\n=== T2e lab-ro scope over SSH (strict host key); outputs redacted, values of get never printed")
SENSITIVE = re.compile(r"private-key|PRIVATE KEY|-----BEGIN|password|passwd|ENC |secret|psk", re.I)


def ssh(cmd):
    r = labtls.ssh_run(NAME, cmd)
    out = labtls._redact((r.stdout + r.stderr).replace("\r", ""))
    return r.returncode, [l for l in out.splitlines() if l.strip()]


REFUSAL = re.compile(r"Command fail|permission|parse error|unknown|invalid|error|not allowed|denied", re.I)
for cmd in ("?", "get ?"):
    rc, lines = ssh(cmd)
    print(f"  $ {cmd}   (exit {rc}, {len(lines)} lines)")
    for l in lines[:60]:
        print(f"      {l}")
scope_ok = True
for cmd in ("show system global", "show vpn certificate local Fortinet_GUI_Server", "config system global",
            "execute time", "diagnose sys ntp status"):
    rc, lines = ssh(cmd)
    refused = bool(lines) and bool(REFUSAL.search(" ".join(lines[:3]))) and len(lines) <= 5
    scope_ok &= refused
    print(f"  $ {cmd:48} exit {rc}: {'refused' if refused else 'NOT REFUSED'}: {' | '.join(lines[:3])[:160]}")
mark("T2e show/config/execute/diagnose refused", scope_ok)
print("  what get can read (attribute names only; sensitive-looking fields flagged, values never shown):")
for cmd in ("get system status", "get system admin", "get system api-user", "get system accprofile",
            "get system interface", "get system global", "get firewall policy", "get firewall address",
            "get vpn certificate local", "get vpn certificate ca", "get router info routing-table all",
            "get log memory filter"):
    rc, lines = ssh(cmd)
    if lines and REFUSAL.search(" ".join(lines[:3])) and len(lines) <= 5:
        print(f"    $ {cmd:36} refused: {' | '.join(lines[:2])[:120]}")
        continue
    attrs = []
    for l in lines:
        m = re.match(r"\s*([A-Za-z][\w\- ]{0,40}?)\s*:", l)
        if m and m[1] not in attrs:
            attrs.append(m[1])
    flags = sorted({SENSITIVE.search(l)[0].lower() for l in lines if SENSITIVE.search(l)})
    print(f"    $ {cmd:36} READABLE, {len(lines)} lines; sensitive-looking: {flags or 'none'}")
    print(f"        attributes: {', '.join(attrs[:30])}{' ...' if len(attrs) > 30 else ''}")

# ---------------------------------------------------------------- T2f
print("\n=== T2f search for both tokens (exact bytes, ASCII and UTF-16LE); paths only, never contents")
toks = [_real_read("old"), _real_read("current")]
needles = [t.encode() for t in toks] + [t.encode("utf-16-le") for t in toks]
HOME = os.path.expanduser("~")
roots = [REPO, f"{HOME}/VMs", f"{HOME}/.lab-session",
         f"{HOME}/.claude/projects/-Users-<account>-Learning-SOAR-with-hands-on-labs",
         "<scratch>",
         f"{HOME}/Library/Saved Application State/com.utmapp.UTM.savedState",
         f"{HOME}/Library/Saved Application State/com.apple.Terminal.savedState", f"{HOME}/Library/Logs",
         f"{HOME}/.bash_history", f"{HOME}/.zsh_history", f"{HOME}/.bash_sessions", f"{HOME}/.zsh_sessions",
         f"{HOME}/.python_history"]
SKIP_EXT = (".qcow2", ".img", ".iso", ".raw", ".vmdk")
CAP = 200 * 1024 * 1024
total_hits = 0
for root in roots:
    if not os.path.exists(root):
        print(f"  {root}: not present")
        continue
    files = scanned = skipped = unreadable = 0
    size = 0
    hits = []
    walker = [(os.path.dirname(root), [], [os.path.basename(root)])] if os.path.isfile(root) else os.walk(root)
    for d, _, fs in walker:
        for fn in fs:
            p = os.path.join(d, fn)
            files += 1
            try:
                if os.path.islink(p) or not os.path.isfile(p):
                    continue
                s = os.path.getsize(p)
                if fn.endswith(SKIP_EXT) or s > CAP:
                    skipped += 1
                    continue
                with open(p, "rb") as fh:
                    data = fh.read()
            except OSError:
                unreadable += 1
                continue
            scanned += 1
            size += len(data)
            if any(n in data for n in needles):
                hits.append(p)
    total_hits += len(hits)
    print(f"  {root}: {scanned} files scanned ({size / 1e6:.1f} MB), {skipped} skipped (disk image or >200 MB), "
          f"{unreadable} unreadable; hits: {len(hits)}")
    for p in hits:
        print(f"      HIT: {p}")
clip = subprocess.run(["pbpaste"], capture_output=True).stdout
in_clip = any(n in clip for n in needles)
print(f"  clipboard holds a token: {'YES' if in_clip else 'no'} (compared in memory, not printed)")
del toks, needles, clip
print("  not searched: UTM's app container (~/Library/Containers/com.utmapp.UTM): macOS asks permission "
      "for another app's data; and the FortiGate's own disk and logs")
mark("T2f token found nowhere", total_hits == 0, f"{total_hits} file hits")

print("\nNot testable here: the source-address restriction (trusthost 192.168.64.1/32 on soar-api and lab-ro). "
      "No other host can reach port1 HTTPS/SSH without a policy change.")
summary()
sys.exit(0 if all(results.values()) else 1)
