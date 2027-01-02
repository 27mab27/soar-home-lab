"""M2 session 5, configuration monitoring tests B and C, through the pinned API connection (soar-api token).
B: create and delete the address soar_m2_test (the monitor excludes soar-api changes to soar_* addresses: 0 alerts).
C: two minutes later, change the comment on lab_victim_host and put the original back (2 alerts expected).
Before B and before C, lab-session check runs; the test does not run if it fails. The token is read from the
Keychain only after the session pin (SSH anchor -> fingerprint) and goes only into the Authorization header of a
pinned connection (tools/labtls.py). It is never printed, and response bodies are not printed: only status codes,
the comment values, and hashes of the address table before and after. Nothing else is written."""
import datetime as dt, hashlib, json, os, sys, time
REPO = "~/Learning SOAR with hands-on labs/soar-home-lab"
sys.path.insert(0, REPO + "/tools/lab-session"); sys.path.insert(0, REPO + "/tools"); sys.path.insert(0, os.path.expanduser("~/VMs/m2-evidence"))
import lab_session as L, s1lib as S, labtls, lab_token

NAME, TEST_ADDR, EDIT_ADDR = "fgt.lab.internal", "soar_m2_test", "lab_victim_host"
MONITOR, GAP = "lab_firewall_config_change", 120
def utc(e=None): return dt.datetime.fromtimestamp(time.time() if e is None else float(e), dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
def p(*a): print(S.mask(" ".join(str(x) for x in a)), flush=True)
calls = []

p(f"== M2 session 5 configuration monitoring tests B and C, started {utc()}")
p("== check before B")
rc = L.check(); p(f"check exit {rc}")
if rc != 0: sys.exit("check failed: tests not run")
pins, info = labtls.session_pin(NAME)
p(f"session pin set: SSH host key matched lab-pins; lab-ro read {labtls.GUI_CERT} fingerprint; HTTPS certificate matched")

def call(method, path, body=None, label=None):
    token = lab_token.read("current")
    headers = {"Authorization": "Bearer " + token, "Accept": "application/json"}
    data = None
    if body is not None:
        data = json.dumps(body); headers["Content-Type"] = "application/json"
    conn = labtls.PinnedHTTPSConnection(NAME, pins=pins, timeout=15)
    try:
        sent = time.time()
        conn.request(method, "/api/v2/" + path, body=data, headers=headers)
        r = conn.getresponse(); raw = r.read(); done = time.time()
    finally:
        conn.close(); del token, headers
    if label: calls.append((label, method, path, r.status, sent, done))
    try: js = json.loads(raw) if raw else {}
    except ValueError: js = {}
    return r.status, js, sent, done

def table():
    st, js, _, _ = call("GET", "cmdb/firewall/address")
    if st != 200: sys.exit(f"cannot read the address table (HTTP {st}); stopping")
    res = js.get("results", [])
    return {e["name"]: json.dumps(e, sort_keys=True) for e in res}
def digest(t): return hashlib.sha256(json.dumps(t, sort_keys=True).encode()).hexdigest()[:16]
def comment(js): return ((js.get("results") or [{}])[0]).get("comment", "")

p("\n== before")
before = table()
p(f"  address table: {len(before)} entries, sha256/16 {digest(before)}")
st, _, _, _ = call("GET", f"cmdb/firewall/address/{TEST_ADDR}")
p(f"  GET {TEST_ADDR} -> HTTP {st} (404 = not there)")
if st != 404: sys.exit(f"{TEST_ADDR} already exists; stopping")
st, js, _, _ = call("GET", f"cmdb/firewall/address/{EDIT_ADDR}")
if st != 200: sys.exit(f"cannot read {EDIT_ADDR} (HTTP {st}); stopping")
orig = comment(js)
p(f"  {EDIT_ADDR} comment: {orig!r}")

p(f"\n== B: create and delete {TEST_ADDR}")
st, _, s, d = call("POST", "cmdb/firewall/address", {"name": TEST_ADDR, "subnet": "10.77.99.99 255.255.255.255",
                   "comment": "M2 session 5 test B, deleted at once"}, label="B1 create")
p(f"  {utc(s)}  POST   cmdb/firewall/address ({TEST_ADDR}, 10.77.99.99/32) -> HTTP {st} ({(d - s) * 1000:.0f} ms)")
if st != 200: sys.exit("create refused; stopping (nothing to undo)")
st, _, s, d = call("DELETE", f"cmdb/firewall/address/{TEST_ADDR}", label="B2 delete")
p(f"  {utc(s)}  DELETE cmdb/firewall/address/{TEST_ADDR} -> HTTP {st} ({(d - s) * 1000:.0f} ms)")
b_end = d
st2, _, _, _ = call("GET", f"cmdb/firewall/address/{TEST_ADDR}")
p(f"  GET {TEST_ADDR} -> HTTP {st2} (404 = gone)")
if st != 200 or st2 != 404: sys.exit(f"{TEST_ADDR} may still exist; stopping before C")

wait = b_end + GAP - time.time()
p(f"\n== waiting {wait:.0f} s so C starts {GAP} s after B's last call")
time.sleep(max(0, wait - 5))
p("== check before C")
rc = L.check(); p(f"check exit {rc}")
if rc != 0: sys.exit("check failed: C not run (B is complete and verified)")
time.sleep(max(0, b_end + GAP - time.time()))

p(f"\n== C: change the comment on {EDIT_ADDR}, then put the original back")
probe = "M2 session 5 test C (restored by the test)"
st, _, s, d = call("PUT", f"cmdb/firewall/address/{EDIT_ADDR}", {"comment": probe}, label="C1 edit")
p(f"  {utc(s)}  PUT    cmdb/firewall/address/{EDIT_ADDR} comment={probe!r} -> HTTP {st} ({(d - s) * 1000:.0f} ms)")
_, js, _, _ = call("GET", f"cmdb/firewall/address/{EDIT_ADDR}")
p(f"  read back: {comment(js)!r}")
st, _, s, d = call("PUT", f"cmdb/firewall/address/{EDIT_ADDR}", {"comment": orig}, label="C2 restore")
p(f"  {utc(s)}  PUT    cmdb/firewall/address/{EDIT_ADDR} comment={orig!r} -> HTTP {st} ({(d - s) * 1000:.0f} ms)")
_, js, _, _ = call("GET", f"cmdb/firewall/address/{EDIT_ADDR}")
back = comment(js)
p(f"  read back: {back!r}; equals the original: {back == orig}")
c_end = d

p("\n== after: is the original configuration back?")
after = table()
diff = sorted(n for n in set(before) | set(after) if before.get(n) != after.get(n))
p(f"  address table: {len(after)} entries, sha256/16 {digest(after)}; entries that differ from before: {diff or 'none'}")
p(f"  {EDIT_ADDR} identical to before (every field): {before.get(EDIT_ADDR) == after.get(EDIT_ADDR)}")
p(f"  {TEST_ADDR} present after: {TEST_ADDR in after}")

p("\n== API calls that changed something (Mac UTC, time the request was sent)")
for label, m, path, st, s, d in calls:
    p(f"  {label:<10} {utc(s)}  {m:<6} {path}  HTTP {st}")
p(f"  gap from B's last call to C's first call: {calls[2][4] - calls[1][5]:.1f} s")

p("\n== FortiGate configuration events in lab_fortigate (waiting for the monitor's runs to cover them)")
t_lo = calls[0][4] - 60
deadline = time.time() + 240
while True:
    ev = S.search(f'index=lab_fortigate type=event subtype=system cfgpath=* _index_earliest={t_lo:.0f} '
                  '| eval it=_indextime, et=_time | table it et user ui action cfgpath cfgobj cfgattr logid', f"{t_lo - 3600:.0f}", "+1h")
    last_it = max([float(r["it"]) for r in ev] or [0])
    need = (int(last_it) // 60) * 60 + 60
    sch = S.search(f'index=_internal sourcetype=scheduler savedsearch_name={MONITOR} | eval st=scheduled_time '
                   '| table st status result_count fired suppressed', f"{t_lo:.0f}", "now")
    covered = any(float(r["st"]) >= need for r in sch)
    if (len(ev) >= 4 and covered) or time.time() > deadline: break
    time.sleep(10)
p(f"  configuration events indexed since {utc(t_lo)}: {len(ev)}")
for r in sorted(ev, key=lambda r: float(r["it"])):
    p(f"    indexed {utc(r['it'])}  event {utc(r['et'])}  {r.get('user')} {r.get('ui')}  {r.get('action')} {r.get('cfgpath')} "
      f"{r.get('cfgobj')}  cfgattr {r.get('cfgattr')}  logid {r.get('logid')}")
p(f"\n== {MONITOR}: scheduled runs from {utc(t_lo)} (covered through the minute after the last event: {covered})")
for r in sorted(sch, key=lambda r: float(r["st"])):
    p(f"    run {utc(r['st'])[11:19]}Z  {r.get('status')}  results {r.get('result_count')}  fired {r.get('fired') or 0}  suppressed {r.get('suppressed') or 0}")
st, d = S.rest("GET", f"/servicesNS/-/-/alerts/fired_alerts/{MONITOR}", {"output_mode": "json", "count": "0"})
ents = [e for e in (json.loads(d).get("entry", []) if st == 200 else []) if float(e["content"].get("trigger_time", 0)) >= t_lo]
p(f"  Triggered Alerts (REST) since {utc(t_lo)}: {len(ents)}")
for e in sorted(ents, key=lambda e: float(e["content"]["trigger_time"])):
    c = e["content"]; s2, d2 = S.rest("GET", f"/services/search/jobs/{c.get('sid')}/results", {"output_mode": "json", "count": "0"})
    rows = json.loads(d2).get("results", []) if s2 == 200 else []
    p(f"    {utc(c['trigger_time'])}  rows {len(rows)}:", [(x.get("user"), x.get("action"), x.get("cfgobj"), x.get("cfgattr")) for x in rows])
au = S.search(f'index=_audit action=alert_fired ss_name={MONITOR} | eval t=_time | table t', f"{t_lo:.0f}", "now")
p(f"  _audit alert_fired since {utc(t_lo)}: {len(au)}", [utc(r["t"])[11:19] for r in sorted(au, key=lambda r: float(r["t"]))])
p(f"\n== finished {utc()}")
