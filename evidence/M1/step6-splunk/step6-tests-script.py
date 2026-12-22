"""M1 step 6 tests. Usage: python3 -I step6-tests-script.py TEST [TEST ...]
TEST: CFG S1 S2 S3 S4 S5 S6 S7 R1   (S8 is run by hand: it needs the VMs off)

Secrets: Splunk's admin password is read from the login Keychain into memory and sent only as HTTP
Basic auth over TLS verified against the lab root and the name splunk.lab.internal. It is never
printed. Searches for it pass it on stdin, never in argv or the environment.
"""
import base64, http.client, json, os, re, socket, ssl, subprocess, sys, time, uuid

REPO = "~/Learning SOAR with hands-on labs/soar-home-lab"
TOOLS = os.path.join(REPO, "tools")
sys.path.insert(0, TOOLS)
sys.path.insert(0, os.path.join(TOOLS, "lab-session"))
import labtls  # noqa: E402
import lab_session as ls  # noqa: E402

NAME = "splunk.lab.internal"
ROOT_CA = os.path.expanduser("~/VMs/lab-ca/root/root.crt")
IMG = "splunk/splunk@sha256:ec978ca2a21f67fbc0ded8f3de5ba488e1b780c91bf90cb1e3b6eeec35babfff"
CT = "m1-splunk"
OPENSSL = "/usr/local/opt/openssl@3/bin/openssl"
STATE = os.path.expanduser("~/VMs/m1-evidence/step6-markers.json")
LAB_IP = labtls.lab_address(NAME)
results = {}


def mark(k, ok, note=""):
    results[k] = ok
    print(f"[{k}] {'PASS' if ok else 'FAIL'}{': ' + note if note else ''}", flush=True)


def sh(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def lab_ctx():
    ctx = ssl.create_default_context(cafile=ROOT_CA)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def tls_connect(port, server_name, ctx, addr="127.0.0.1"):
    raw = socket.create_connection((addr, port), timeout=10)
    return ctx.wrap_socket(raw, server_hostname=server_name)


class NamedHTTPS(http.client.HTTPSConnection):
    """HTTPS to an address, verifying a name (the certificate is for splunk.lab.internal)."""
    def __init__(self, addr, port, name, ctx, timeout=120):
        super().__init__(addr, port, context=ctx, timeout=timeout)
        self._name = name

    def connect(self):
        raw = socket.create_connection((self.host, self.port), self.timeout)
        self.sock = self._context.wrap_socket(raw, server_hostname=self._name)


def kc_password():
    r = sh(["security", "find-generic-password", "-s", "soar-lab-splunk-admin", "-a", "admin", "-w"])
    if r.returncode != 0:
        sys.exit("no Splunk admin password in the Keychain")
    return r.stdout.rstrip("\n")


def rest(method, path, params=None, user="admin", pw=None):
    pw = kc_password() if pw is None else pw
    body = None
    headers = {"Authorization": "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()}
    q = dict(params or {}, output_mode="json")
    enc = "&".join(f"{k}={__import__('urllib.parse').parse.quote(str(v))}" for k, v in q.items())
    if method == "GET":
        path = f"{path}?{enc}"
    else:
        body = enc
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    c = NamedHTTPS("127.0.0.1", 8089, NAME, lab_ctx())
    try:
        c.request(method, path, body=body, headers=headers)
        r = c.getresponse()
        raw = r.read().decode(errors="replace")
    finally:
        c.close()
        del headers, pw
    return r.status, raw


def search(spl, earliest="-24h"):
    st, raw = rest("POST", "/services/search/jobs/export", {"search": spl, "earliest_time": earliest})
    rows = []
    for line in raw.splitlines():
        try:
            o = json.loads(line)
        except ValueError:
            continue
        if isinstance(o, dict) and o.get("result"):
            rows.append(o["result"])
    return st, rows


def utc(ts):
    try:
        return time.strftime("%H:%M:%S", time.gmtime(float(ts)))
    except ValueError:  # search results give _time as text, e.g. '2026-12-16 22:08:35.000 GMT'
        return str(ts)


def load_state():
    try:
        return json.load(open(STATE))
    except OSError:
        return {}


def save_state(d):
    json.dump(d, open(STATE, "w"), indent=1)


# ---------------------------------------------------------------- CFG
def t_cfg():
    print("=== CFG effective configuration (btool --debug: which file wins), version, KV store, telemetry")
    print("  " + sh(["docker", "exec", CT, "cat", "/opt/splunk/etc/splunk.version"]).stdout.replace("\n", "  "))
    for conf, stanza, keys in (("inputs", "tcp://5514", None), ("inputs", "splunktcp://9997", ["disabled"]),
                               ("inputs", "http", ["disabled", "port"]), ("indexes", "lab_victim", None),
                               ("server", "sslConfig", ["serverCert", "sslVersions", "sslVersionsForClient", "sslPassword"]),
                               ("server", "dataplaneSslConfig", None),
                               ("web", "settings", ["enableSplunkWebSSL", "serverCert", "privKeyPath", "sslVersions", "updateCheckerBaseURL"]),
                               ("telemetry", "general", ["sendAnonymizedUsage", "sendLicenseUsage", "sendAnonymizedWebAnalytics", "sendSupportUsage"])):
        r = sh(["docker", "exec", "-u", "splunk", CT, "/opt/splunk/bin/splunk", "btool", conf, "list", stanza, "--debug"])
        print(f"  btool {conf} [{stanza}]:")
        for l in r.stdout.splitlines():
            path, _, setting = l.partition(" ")
            key = setting.strip().split("=", 1)[0].strip()
            if keys is None or key in keys or setting.strip().startswith("["):
                val = setting.strip()
                if key == "sslPassword":
                    val = "sslPassword = <set, not shown>"
                print(f"    {path.replace('/opt/splunk/etc/', ''):<55} {val}")
    r = sh(["docker", "exec", "-u", "splunk", CT, "bash", "-c",
            "cd /opt/splunk/etc/auth && stat -c '%U %a %s %n' lab_server.pem dp_ca.pem server_dp.pem server.pem 2>&1"])
    print("  etc/auth certificate files (owner mode bytes name):")
    for l in r.stdout.splitlines():
        print("    " + l)
    # D1: usage reporting off = the splunk_instrumentation app disabled (read-only local/app.conf from the repo)
    r = sh(["docker", "exec", "-u", "splunk", CT, "/opt/splunk/bin/splunk", "btool", "--app=splunk_instrumentation",
            "app", "list", "install", "--debug"])
    print("  btool app [install] in the splunk_instrumentation app context:")
    for l in r.stdout.splitlines():
        if " state " in l or l.rstrip().endswith("[install]"):
            print("    " + l.replace("/opt/splunk/etc/", ""))
    st, raw = rest("GET", "/services/apps/local/splunk_instrumentation")
    try:
        app_disabled = json.loads(raw)["entry"][0]["content"].get("disabled")
    except (ValueError, KeyError, IndexError):
        app_disabled = None
    print(f"  REST apps/local/splunk_instrumentation HTTP {st}: disabled={app_disabled}")
    st_t, raw = rest("GET", "/servicesNS/nobody/splunk_instrumentation/admin/telemetry/general")
    print(f"  REST telemetry/general (the app's own endpoint) HTTP {st_t}")
    # all saved searches of all apps (a disabled app's own namespace answers 404)
    st_s, raw = rest("GET", "/servicesNS/-/-/saved/searches", {"count": 0})
    try:
        sched = [e["name"] for e in json.loads(raw).get("entry", []) if e.get("acl", {}).get("app") == "splunk_instrumentation"
                 and e["content"].get("is_scheduled") and not e["content"].get("disabled")]
    except ValueError:
        sched = ["unreadable"]
    print(f"  enabled scheduled searches from splunk_instrumentation (all apps listed): HTTP {st_s}, {len(sched)} {sched[:5]}")
    # D2: KV store disabled. A disabled KV store has no "disabled" flag to read: its status endpoint answers
    # 503 "KVStore is unavailable". Evidence instead: the setting, no mongod process, no mongod start since
    # splunkd's last start, and server/info.
    r = sh(["docker", "exec", "-u", "splunk", CT, "/opt/splunk/bin/splunk", "btool", "server", "list", "kvstore", "--debug"])
    kv_lines = [l for l in r.stdout.splitlines() if l.rstrip().endswith("[kvstore]") or " disabled " in l]
    for l in kv_lines:
        print("    " + l.replace("/opt/splunk/etc/", ""))
    kv_set = any(l.split(" disabled ", 1)[1].strip(" =").lower() in ("true", "1") for l in kv_lines if " disabled " in l)
    st, raw = rest("GET", "/services/kvstore/status")
    print(f"  REST kvstore/status HTTP {st}: {raw[:120]}")
    st, raw = rest("GET", "/services/server/info")
    try:
        kv_info = json.loads(raw)["entry"][0]["content"].get("kvStoreStatus")
    except (ValueError, KeyError, IndexError):
        kv_info = None
    print(f"  REST server/info kvStoreStatus: {kv_info}")
    mongo = sh(["docker", "exec", CT, "bash", "-c", "pgrep -a mongod | cut -c1-80"]).stdout.strip()
    print(f"  mongod processes in the container: {mongo or 'none'}")
    starts = sh(["docker", "exec", "-u", "splunk", CT, "bash", "-c",
                 "awk '/ServerConfig .* My hostname is/{n=0} /MongodRunner .*Starting mongod/{n++} END{print n+0}' "
                 "/opt/splunk/var/log/splunk/splunkd.log"]).stdout.strip()
    print(f"  'Starting mongod' lines in splunkd.log since splunkd's last start: {starts}")
    kv_off = kv_set and not mongo and starts == "0" and kv_info != "ready"
    # health: bulletin messages and splunkd health report
    st, raw = rest("GET", "/services/messages")
    msgs = []
    try:
        msgs = [(e["name"], e["content"].get("message", "")) for e in json.loads(raw)["entry"]]
        print(f"  Splunk messages (bulletin) HTTP {st}: {len(msgs)}")
        for n, m in msgs:
            print(f"    {n}: {m[:220]}")
    except (ValueError, KeyError):
        print(f"  messages HTTP {st}")
    st, raw = rest("GET", "/services/server/health/splunkd/details")
    overall, bad = None, []
    try:
        c = json.loads(raw)["entry"][0]["content"]
        overall = c.get("health")

        def walk(node, path):
            for name, sub in (node.get("features") or {}).items():
                if sub.get("health") != "green":
                    reasons = "; ".join(str(v.get("reason", v)) if isinstance(v, dict) else str(v)
                                        for v in (sub.get("reasons") or {}).values())[:200]
                    bad.append(f"{path + name}: {sub.get('health')}" + (f" ({reasons})" if reasons else ""))
                walk(sub, path + name + " > ")
        walk(c, "")
    except (ValueError, KeyError, IndexError):
        pass
    print(f"  splunkd health report HTTP {st}: overall={overall}; not green: {len(bad)}")
    for b in bad:
        print(f"    {b}")
    mark("CFG D1 usage reporting off", app_disabled is True and st_t != 200 and st_s == 200 and not sched)
    mark("CFG D2 KV store disabled", kv_off)
    mark("CFG health clean", not msgs and overall == "green")


# ---------------------------------------------------------------- S1
def t_s1():
    print("=== S1 TLS on 8000 and 8089 (connect to 127.0.0.1, verify the name)")
    ok_all = True
    for port in (8000, 8089):
        try:
            with tls_connect(port, NAME, lab_ctx()) as t:
                cert = t.getpeercert()
                cn = dict(x[0] for x in cert["subject"]).get("commonName")
                print(f"  {port} lab root + {NAME}: OK  {t.version()} {t.cipher()[0]}  CN={cn} serial={cert['serialNumber'].lower()}")
                a = True
        except (ssl.SSLError, OSError) as e:
            print(f"  {port} lab root + {NAME}: FAILED {e}")
            a = False
        try:
            tls_connect(port, NAME, ssl.create_default_context()).close()
            print(f"  {port} system trust (no lab root): CONNECTED (should have failed)")
            b = False
        except ssl.SSLCertVerificationError as e:
            print(f"  {port} system trust (no lab root): refused: {e.verify_message}")
            b = True
        c_ok = True
        for wrong in ("fgt.lab.internal", "localhost"):
            try:
                tls_connect(port, wrong, lab_ctx()).close()
                print(f"  {port} lab root + wrong name {wrong}: CONNECTED (should have failed)")
                c_ok = False
            except ssl.SSLCertVerificationError as e:
                print(f"  {port} lab root + wrong name {wrong}: refused: {e.verify_message}")
        v_ok = True
        for flag, should in (("-tls1", False), ("-tls1_1", False), ("-tls1_2", True), ("-tls1_3", None)):
            r = sh([OPENSSL, "s_client", "-connect", f"127.0.0.1:{port}", "-servername", NAME, flag,
                    "-cipher", "DEFAULT@SECLEVEL=0", "-CAfile", ROOT_CA], input="", timeout=20)
            out = r.stdout + r.stderr
            m = re.search(r"New, (\S+), Cipher is (\S+)", out)
            got = bool(m and m.group(2) != "(NONE)")
            err = next((l.strip() for l in out.splitlines() if re.search(r"alert|no protocols|wrong version|unsupported", l, re.I)), "")
            print(f"  {port} openssl {flag:8} -> {'handshake ' + m.group(1) + ' ' + m.group(2) if got else 'refused'}"
                  f"{'' if got else ' (' + err[:110] + ')'}")
            if should is not None and got != should:
                v_ok = False
        ok_all &= a and b and c_ok and v_ok
    mark("S1 TLS", ok_all)


# ---------------------------------------------------------------- S2
def t_s2():
    print("=== S2 ports")
    out = sh(["ifconfig"]).stdout
    addrs, iface = [], None
    for l in out.splitlines():
        if l and not l[0].isspace():
            iface = l.split(":", 1)[0]
        m = re.match(r"\s+inet (\d+\.\d+\.\d+\.\d+) ", l)
        if m:
            addrs.append((iface, m.group(1)))
    print("  Mac IPv4 addresses: " + ", ".join(f"{a} ({i})" for i, a in addrs))
    print("  docker port: " + " | ".join(sh(["docker", "port", CT]).stdout.strip().splitlines()))
    ports = [8000, 8089, 5514, 8088, 9997, 8065, 8191, 9887]
    expect_open = {("127.0.0.1", 8000), ("127.0.0.1", 8089), (LAB_IP, 5514)}
    ok = True
    print("  from the Mac (TCP connect, 2 s):   " + "  ".join(f"{p:>5}" for p in ports))
    for i, a in addrs:
        row = []
        for p in ports:
            try:
                socket.create_connection((a, p), timeout=2).close()
                st = "open"
            except OSError:
                st = "-"
            row.append(st)
            if (st == "open") != ((a, p) in expect_open):
                ok = False
        print(f"    {a:<15} {i:<9}          " + "  ".join(f"{s:>5}" for s in row))
    for a in ("::1",):
        row = []
        for p in ports:
            try:
                socket.create_connection((a, p), timeout=2).close()
                row.append("open")
                ok = False
            except OSError:
                row.append("-")
        print(f"    {a:<15} {'lo0':<9}          " + "  ".join(f"{s:>5}" for s in row))
    r = sh(["docker", "exec", CT, "cat", "/proc/net/tcp", "/proc/net/tcp6"])
    listen = sorted({int(f.split()[1].split(":")[1], 16) for f in r.stdout.splitlines()[1:]
                     if len(f.split()) > 3 and f.split()[3] == "0A" and ":" in f.split()[1]})
    print(f"  listening inside the container: {listen}")
    inside_ok = 8088 not in listen and 9997 not in listen
    print(f"  8088 and 9997 not listening inside the container: {inside_ok}")
    vcmd = "; ".join(f"timeout 4 bash -c 'exec 3<>/dev/tcp/{LAB_IP}/{p}' 2>/dev/null; echo {p} $?" for p in (5514, 8000, 8089, 8088, 9997))
    code, vout = ls.guest_exec("m1-victim", vcmd, timeout=60)
    vic = dict(l.split() for l in vout.strip().splitlines() if len(l.split()) == 2)
    print("  from m1-victim to " + LAB_IP + " (exit code: 0 = connected, 1 = refused, 124 = timeout): "
          + ", ".join(f"{p}={c}" for p, c in vic.items()))
    vic_ok = vic.get("5514") == "0" and all(vic.get(p) != "0" for p in ("8000", "8089", "8088", "9997"))
    mark("S2 ports", ok and inside_ok and vic_ok)


# ---------------------------------------------------------------- S3 / S4
def wait_found(marker, t_sent, limit=180):
    while time.time() - t_sent < limit:
        st, rows = search(f'search index=lab_victim "{marker}" | fields _time _indextime host source sourcetype index splunk_server _raw')
        if rows:
            return time.time(), rows[0]
        time.sleep(2)
    return None, None


def t_s3():
    print("=== S3 real path: m1-victim -> FortiGate (NAT) -> 192.168.64.1:5514 -> Splunk")
    marker = "M1S3-" + uuid.uuid4().hex[:12]
    line = f"<13>{time.strftime('%b %d %H:%M:%S', time.gmtime())} m1-victim lab-s3: {marker} test line from the victim"
    t0 = time.time()
    # the guest agent runs /usr/bin/dash, which has no /dev/tcp: bash does the sending
    code, out = ls.guest_exec("m1-victim", f"bash -c \"printf '%s\\\\n' '{line}' > /dev/tcp/{LAB_IP}/5514\"; echo sent $?",
                              timeout=60)
    t1 = time.time()
    t_sent = (t0 + t1) / 2
    print(f"  sent at Mac {utc(t_sent)} UTC (guest agent round trip {t1 - t0:.1f} s): {out.strip()}")
    print(f"  line: {line}")
    t_found, row = wait_found(marker, t_sent)
    if not row:
        mark("S3 real path", False, "not found within 180 s")
        return
    print(f"  found by search after {t_found - t_sent:.1f} s; _indextime - sent = {float(row['_indextime']) - t_sent:+.1f} s")
    for k in ("index", "host", "source", "sourcetype", "_time", "_indextime", "splunk_server"):
        v = row.get(k)
        print(f"    {k:<12} {v}{'  (' + utc(v) + ' UTC)' if k in ('_time', '_indextime') and v else ''}")
    print(f"    _raw         {row.get('_raw')}")
    st = load_state()
    st["s3"] = {"marker": marker, "host": row.get("host"), "source": row.get("source"), "sent": t_sent}
    save_state(st)
    mark("S3 real path", row.get("index") == "lab_victim")


def t_s4():
    print("=== S4 origin limit: a fake 'Failed password' line sent from the Mac to 192.168.64.1:5514")
    marker = "M1S4-" + uuid.uuid4().hex[:12]
    line = (f"<38>{time.strftime('%b %d %H:%M:%S', time.gmtime())} m1-victim sshd[4242]: Failed password for root "
            f"from 10.77.10.10 port 50000 ssh2 {marker}")
    t_sent = time.time()
    s = socket.create_connection((LAB_IP, 5514), timeout=5)
    s.sendall((line + "\n").encode())
    s.close()
    print(f"  sent at Mac {utc(t_sent)} UTC: {line}")
    t_found, row = wait_found(marker, t_sent)
    if not row:
        mark("S4 recorded", False, "fake line not found")
        return
    s3 = load_state().get("s3", {})
    print(f"  found after {t_found - t_sent:.1f} s")
    st, rows = search(f'search index=lab_victim ("{marker}" OR "{s3.get("marker", "none")}") | fields *')
    by = {("S4 fake (Mac)" if marker in r.get("_raw", "") else "S3 real (victim)"): r for r in rows}
    keys = sorted({k for r in by.values() for k in r if not k.startswith("_bkt") and k not in ("_cd", "_serial", "_si", "_sourcetype")})
    print(f"  field                 {'S3 real (victim)':<40} S4 fake (Mac)")
    differ = []
    for k in keys:
        a, b = by.get("S3 real (victim)", {}).get(k), by.get("S4 fake (Mac)", {}).get(k)
        if k in ("_raw", "_time", "_indextime", "timestamp", "date_second", "date_minute", "date_hour", "punct",
                 "linecount", "_eventtype_color", "date_mday", "date_month", "date_wday", "date_year", "date_zone"):
            continue
        flag = "" if a == b else "   <-- differs"
        if a != b:
            differ.append(k)
        print(f"  {k:<21} {str(a)[:38]:<40} {str(b)[:38]}{flag}")
    print(f"  fields that differ (besides time and message text): {differ or 'none'}")
    mark("S4 recorded", True, "host differs" if "host" in differ else "host is the SAME: Splunk cannot tell them apart by host")
    s4_peers()


def container_peers_5514():
    """Remote addresses of established TCP connections to port 5514, as the container sees them."""
    out = sh(["docker", "exec", CT, "cat", "/proc/net/tcp", "/proc/net/tcp6"]).stdout
    peers = []
    for l in out.splitlines()[1:]:
        f = l.split()
        if len(f) < 4 or f[3] != "01" or ":" not in f[1]:
            continue
        if int(f[1].split(":")[1], 16) != 5514:
            continue
        h, p = f[2].split(":")
        if len(h) == 8:
            ip = ".".join(str(b) for b in reversed(bytes.fromhex(h)))
        else:  # IPv4-mapped IPv6 or IPv6: show the last 4 bytes if mapped
            raw = bytes.fromhex(h)
            words = b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4))
            ip = (".".join(str(b) for b in words[12:]) if words[:12] == b"\0" * 10 + b"\xff\xff" else words.hex())
        peers.append(f"{ip}:{int(p, 16)}")
    return peers


def s4_peers():
    import threading
    print("  S4b sender address as the container sees it (held-open TCP connection to 5514, /proc/net/tcp):")
    s = socket.create_connection((LAB_IP, 5514), timeout=5)
    time.sleep(1)
    mac = container_peers_5514()
    s.close()
    print(f"    from the Mac:                                     {mac or 'none'}")
    time.sleep(2)
    th = threading.Thread(target=ls.guest_exec, args=("m1-victim",
                          f"bash -c 'exec 3<>/dev/tcp/{LAB_IP}/5514; sleep 6'"), kwargs={"timeout": 30})
    th.start()
    time.sleep(4)
    vic = container_peers_5514()
    th.join()
    print(f"    from m1-victim (through the FortiGate NAT):     {vic or 'none'}")
    print(f"    Splunk's connection_host=ip would record the address above, but sourcetype=syslog sets host from the "
          f"line's header")


# ---------------------------------------------------------------- S5
def t_s5():
    print("=== S5 persistence: remove the container (not the volumes), recreate")
    s3 = load_state().get("s3")
    before = sh(["docker", "inspect", "-f", "{{.Id}} {{.Created}}", CT]).stdout.strip()
    print(f"  container before: {before[:12]}... created {before.split()[-1] if before else '-'}")
    r = sh(["docker", "compose", "-f", ls.SPLUNK_COMPOSE, "rm", "--stop", "--force", "splunk"], timeout=400)
    print("  docker compose rm --stop --force splunk: " + " | ".join((r.stdout + r.stderr).strip().splitlines()))
    print(f"  container now: {sh(['docker', 'inspect', '-f', '{{.Id}}', CT]).stdout.strip() or 'absent'}")
    vols = sh(["docker", "volume", "ls", "--format", "{{.Name}}"]).stdout.split()
    print(f"  volumes still present: {[v for v in vols if v.startswith('m1-splunk')]}")
    t0 = time.time()
    rc = ls.splunk_start("S5 recreate")
    print(f"  splunk-start exit {rc} after {time.time() - t0:.0f} s")
    after = sh(["docker", "inspect", "-f", "{{.Id}} {{.Created}}", CT]).stdout.strip()
    print(f"  container after: {after[:12]}... created {after.split()[-1] if after else '-'} (new: {after[:12] != before[:12]})")
    found = False
    if s3:
        st, rows = search(f'search index=lab_victim "{s3["marker"]}" | fields host')
        found = bool(rows)
        print(f"  S3 event {s3['marker']} still searchable: {found}")
    st_ok, _ = rest("GET", "/services/authentication/current-context")
    st_bad, _ = rest("GET", "/services/authentication/current-context", pw="changeme")
    print(f"  Keychain password: HTTP {st_ok}; 'changeme': HTTP {st_bad}")
    st_i, raw = rest("GET", "/services/data/indexes/lab_victim")
    st_l, rawl = rest("GET", "/services/licenser/licenses")
    labels = [(e["content"].get("label"), e["content"].get("type")) for e in json.loads(rawl).get("entry", [])]
    print(f"  index lab_victim: HTTP {st_i}; licences: {labels}")
    with tls_connect(8089, NAME, lab_ctx()) as t:
        serial = t.getpeercert()["serialNumber"].lower()
    print(f"  8089 still presents the lab certificate, serial {serial}")
    # second-start password behaviour: what the image's Ansible did with the admin seed this time
    lg = sh(["docker", "logs", CT]).stdout
    lines = [re.sub(r"\x1b\[[0-9;]*m", "", l) for l in lg.splitlines()]
    for task in ("Hash the password", "Generate user-seed.conf (Linux)", "Apply admin password"):
        status = "task not in log"
        for i, l in enumerate(lines):
            if l.startswith("TASK [") and task in l:
                nxt = [x.strip() for x in lines[i + 1:i + 6] if x.strip() and not x.startswith(("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"))]
                status = nxt[0][:60] if nxt else "?"
                break
        print(f"  image task '{task}': {status}")
    mark("S5 persistence", rc == 0 and found and st_ok == 200 and st_bad == 401 and st_i == 200)


# ---------------------------------------------------------------- S6
def t_s6():
    print("=== S6 secrets")
    for user, pw in (("admin", "changeme"), ("admin", "admin"), ("admin", "")):
        st, _ = rest("GET", "/services/authentication/current-context", user=user, pw=pw)
        print(f"  login {user}:{pw or '<empty>'} -> HTTP {st}")
    st, _ = rest("GET", "/services/authentication/current-context")
    print(f"  login admin:<Keychain password> -> HTTP {st}")
    pw = kc_password()
    keyline = open(os.path.expanduser("~/VMs/lab-ca/issued/splunk.lab.internal/key.pem")).read().splitlines()[1]
    needles = [pw.encode(), keyline.encode()]
    hits = []
    for d, _, fs in os.walk(REPO):
        for fn in fs:
            p = os.path.join(d, fn)
            try:
                data = open(p, "rb").read()
            except OSError:
                continue
            if any(n in data for n in needles) or re.search(rb"-----BEGIN [A-Z ]*PRIVATE KEY-----", data):
                hits.append(p)
    print(f"  repo (incl. .git, compose.yml, the lab app): password, key or any PRIVATE KEY block: {len(hits)} hits {hits}")
    # as root (the image's default user "ansible" cannot read 14 files, e.g. /etc/shadow: grep exit 2), no network
    r = subprocess.run(["docker", "run", "-i", "--rm", "--platform", "linux/amd64", "--network", "none", "--user", "root",
                        "--entrypoint", "grep", IMG,
                        "-rIlF", "-f", "-", "/opt", "/etc", "/tmp", "/root", "/home", "/usr/local"],
                       input=pw + "\n" + keyline + "\n", capture_output=True, text=True, timeout=1200)
    print(f"  image (fresh container from the pinned image, as root, patterns on stdin): grep exit {r.returncode} "
          f"(1 = no match), files: {r.stdout.split() or 'none'}, errors: {len(r.stderr.splitlines())}")
    env = json.loads(sh(["docker", "inspect", "-f", "{{json .Config.Env}}", CT]).stdout)
    shown = [e for e in env if e.startswith("SPLUNK_PASSWORD=")]
    print(f"  docker inspect Config.Env has SPLUNK_PASSWORD: {bool(shown)}; equals the Keychain value: "
          f"{bool(shown) and shown[0].split('=', 1)[1] == pw} (expected; value not shown)")
    lr = subprocess.run(["docker", "logs", CT], capture_output=True)
    logs = lr.stdout + lr.stderr
    print(f"  docker logs contain the password: {pw.encode() in logs}")
    del pw, needles
    mark("S6 secrets", not hits and r.returncode == 1 and bool(shown) and st == 200)


# ---------------------------------------------------------------- S7
def t_s7():
    print("=== S7 licence")
    st, raw = rest("GET", "/services/licenser/licenses")
    for e in json.loads(raw).get("entry", []):
        c = e["content"]
        exp = c.get("expiration_time")
        print(f"  {c.get('label')!r} type={c.get('type')} status={c.get('status')} quota={int(c.get('quota', 0)) / 2**30:.1f} GB "
              f"expires={time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime(int(exp))) if exp else '-'} group={c.get('group_id')}")
    st, raw = rest("GET", "/services/licenser/groups")
    active = [e["name"] for e in json.loads(raw).get("entry", []) if e["content"].get("is_active")]
    print(f"  active licence group: {active}")
    mark("S7 developer licence active", any("Developer" in (e["content"].get("label") or "") and e["content"].get("status") == "VALID"
                                            for e in json.loads(rest("GET", "/services/licenser/licenses")[1]).get("entry", [])))


# ---------------------------------------------------------------- R1
def t_r1():
    print("=== R1 memory with everything running")
    vm = sh(["vm_stat"]).stdout
    page = int(re.search(r"page size of (\d+)", vm).group(1))
    get = lambda k: int(re.search(rf"{k}:\s+(\d+)", vm).group(1)) * page / 2**30  # noqa: E731
    anon, purg, wired, comp = get("Anonymous pages"), get("Pages purgeable"), get("Pages wired down"), get("Pages occupied by compressor")
    used = anon - purg + wired + comp
    print(f"  Mac physical: {int(sh(['sysctl', '-n', 'hw.memsize']).stdout) / 2**30:.0f} GB")
    print(f"  used (app {anon - purg:.2f} + wired {wired:.2f} + compressed {comp:.2f}) = {used:.2f} GB; "
          f"file cache {get('File-backed pages'):.2f} GB; free {get('Pages free'):.2f} GB")
    print("  " + sh(["memory_pressure"]).stdout.strip().splitlines()[-1])
    ps = sh(["ps", "-axo", "rss=,comm="]).stdout.splitlines()
    groups = {}
    for l in ps:
        rss, comm = l.strip().split(None, 1)
        for label, pat in (("UTM/QEMU VMs", r"QEMU|qemu"), ("Virtualization (Docker VM and others)", r"Virtualization"),
                           ("Docker Desktop app", r"Docker Desktop|com\.docker"), ("UTM app", r"/UTM$")):
            if re.search(pat, comm):
                groups[label] = groups.get(label, 0) + int(rss) / 2**20
    for k, v in groups.items():
        print(f"  RSS {k}: {v:.2f} GB")
    print("  docker stats: " + " | ".join(sh(["docker", "stats", "--no-stream", "--format", "{{.Name}} {{.MemUsage}}"]).stdout.strip().splitlines()))
    top = sh(["docker", "exec", CT, "sh", "-c", "ps -eo rss=,comm= | sort -rn | head -8"]).stdout.strip().splitlines()
    print("  inside m1-splunk, largest processes (RSS): " + ", ".join(f"{l.split()[1]} {int(l.split()[0]) / 1024:.0f} MB" for l in top))
    # top's MEM per process includes its compressed pages (RSS does not); split lab vs everything else
    unit = {"B": 1 / 2**30, "K": 1 / 2**20, "M": 1 / 2**10, "G": 1.0}
    tp = sh(["top", "-l", "1", "-o", "mem", "-n", "400", "-stats", "pid,mem"]).stdout.splitlines()
    lab, other, rows = 0.0, 0.0, []
    for l in tp:
        m = re.match(r"\s*(\d+)\s+([\d.]+)([BKMG])[+-]?\s*$", l)
        if not m:
            continue
        gb = float(m.group(2)) * unit[m.group(3)]
        comm = sh(["ps", "-p", m.group(1), "-o", "comm="]).stdout.strip() if gb >= 0.05 else ""
        if re.search(r"QEMU|qemu|com\.apple\.Virtualization\.VirtualMachine|Docker Desktop|com\.docker|/UTM\.app/", comm):
            lab += gb
            rows.append(f"{os.path.basename(comm)[:28]} {gb:.2f}")
        else:
            other += gb
    print(f"  top MEM (incl. compressed): lab processes {lab:.2f} GB [{', '.join(rows)}]; all other processes {other:.2f} GB")
    mark("R1 memory under 12 GB", used < 12, f"{used:.2f} GB used")


TESTS = {"CFG": t_cfg, "S1": t_s1, "S2": t_s2, "S3": t_s3, "S4": t_s4, "S5": t_s5, "S6": t_s6, "S7": t_s7, "R1": t_r1}
if __name__ == "__main__":
    for t in sys.argv[1:]:
        TESTS[t]()
        print(flush=True)
    print("summary: " + ", ".join(f"{k} {'PASS' if v else 'FAIL'}" for k, v in results.items()))
