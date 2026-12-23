"""M2 session 1, test L1e: attribution. Create and delete a test address soar_m2_test with the API token;
the FortiGate's event log lines for it, in lab_fortigate, must show the account name soar-api.
The token is read from the Keychain only after the session pin (SSH anchor -> fingerprint), and goes only
into the Authorization header of a pinned connection (tools/labtls.py). Never printed; response bodies are
not printed, only status codes. Check runs first."""
import sys, os, json, time, datetime, urllib.parse
repo = sys.argv[1]
sys.path.insert(0, repo + "/tools/lab-session"); sys.path.insert(0, repo + "/tools"); sys.path.insert(0, os.path.dirname(__file__))
import lab_session as L, s1lib as S, labtls, lab_token
NAME, ADDR = "fgt.lab.internal", "soar_m2_test"
print(f"== L1e at {datetime.datetime.now(datetime.timezone.utc):%Y-%m-%dT%H:%M:%SZ}")
rc = L.check(); print(f"check exit {rc}")
if rc != 0: sys.exit("check failed: test not run")
pins, info = labtls.session_pin(NAME)
print(f"session pin set: SSH host key matched lab-pins; lab-ro read {labtls.GUI_CERT} fingerprint; HTTPS certificate matched")
def call(method, path, body=None):
    token = lab_token.read("current")
    headers = {"Authorization": "Bearer " + token, "Accept": "application/json"}
    data = None
    if body is not None:
        data = json.dumps(body); headers["Content-Type"] = "application/json"
    conn = labtls.PinnedHTTPSConnection(NAME, pins=pins, timeout=15)
    try:
        conn.request(method, "/api/v2/" + path, body=data, headers=headers)
        r = conn.getresponse(); r.read(); return r.status
    finally:
        conn.close(); del token, headers
t0 = time.time()
st = call("GET", f"cmdb/firewall/address/{ADDR}")
print(f"GET    cmdb/firewall/address/{ADDR} -> HTTP {st} (404 = not there before the test)")
if st != 404: sys.exit("the test address already exists; stopping")
st = call("POST", "cmdb/firewall/address", {"name": ADDR, "subnet": "10.77.99.99 255.255.255.255", "comment": "M2 L1e attribution test, deleted at once"})
print(f"POST   cmdb/firewall/address ({ADDR}, 10.77.99.99/32) -> HTTP {st}")
st = call("DELETE", f"cmdb/firewall/address/{ADDR}")
print(f"DELETE cmdb/firewall/address/{ADDR} -> HTTP {st}")
st = call("GET", f"cmdb/firewall/address/{ADDR}")
print(f"GET    cmdb/firewall/address/{ADDR} -> HTTP {st} (404 = gone)")
deadline, rows = time.time() + 120, []
while time.time() < deadline:
    rows = S.search(f'index=lab_fortigate "{ADDR}" | sort _time | eval lag=round(_indextime-_time,1) | table _time lag logid type subtype level user ui action cfgtid cfgpath cfgobj cfgattr msg', earliest="-15m")
    if len(rows) >= 2: break
    time.sleep(3)
print(f"== event lines in lab_fortigate that name {ADDR}: {len(rows)} (searchable {time.time() - t0:.1f} s after the first API call)")
for r in rows: print("  " + S.mask(" | ".join(f"{k}={r.get(k, '<none>')}" for k in ("_time","lag","logid","type","subtype","level","user","ui","action","cfgpath","cfgobj","cfgattr","msg"))))
rows = S.search('index=lab_fortigate type=event user="soar-api" | stats count by logid action', earliest="-15m")
print("== all event lines with user=soar-api in the last 15 min:", rows)
