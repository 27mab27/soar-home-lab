"""M2 session 4, item 3: one burst of 8 failed logins against lab_ssh_bruteforce after the shared fields were added
(rule_name, urgency=medium, dest=host; event_id formula unchanged). Expect exactly one triggered alert whose result
carries rule_name, urgency, src, dest and event_id; event_id must equal md5(src|first_seen) as before. Counted from
Splunk's own history: Triggered Alerts, _audit alert_fired, and scheduler.log once the burst has left the window.
usage: s4-ssh-burst-script.py REPO
"""
import datetime, hashlib, json, os, re, secrets, subprocess, sys, time
repo = sys.argv[1]
here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, repo + "/tools/lab-session")
sys.path.insert(0, here)
import lab_session as L  # noqa: E402
import s1lib as S  # noqa: E402

NAME = "lab_ssh_bruteforce"
SHARED = ("rule_name", "urgency", "src", "dest", "event_id")
iso = lambda ep: datetime.datetime.fromtimestamp(float(ep), datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"  # noqa: E731


def fired():
    st, d = S.rest("GET", "/servicesNS/-/-/alerts/fired_alerts/-", {"output_mode": "json", "count": "0"})
    return [e for e in json.loads(d).get("entry", []) if e["content"].get("savedsearch_name") == NAME]


print(f"== one SSH burst for {NAME} at {iso(time.time())}")
rc = L.check()
if rc != 0:
    sys.exit(f"check failed (exit {rc}): not run")
before = {e["id"] for e in fired()}
user = "s4x" + secrets.token_hex(4)
t0 = time.time()
p = subprocess.run([repo + "/tools/lab-attack/lab-attack", "ssh-fail", "--attempts", "8", "--user", user],
                   capture_output=True, text=True)
out = p.stdout + p.stderr
for line in out.splitlines():
    if not re.match(r"\s+(ok|FAIL)\s|check at|RESULT", line):
        print(line)
if p.returncode != 0:
    sys.exit(f"tool exit {p.returncode}")

new = []
for _ in range(60):
    new = [e for e in fired() if e["id"] not in before]
    if new:
        break
    time.sleep(3)
print(f"\n-- new Triggered Alerts for {NAME}: {len(new)} (expected 1)")
for e in new:
    c = e["content"]
    st, d = S.rest("GET", f"/services/search/jobs/{c['sid']}/results", {"output_mode": "json", "count": "0"})
    rows = json.loads(d).get("results", []) if st == 200 else []
    print(f"trigger_time {iso(c['trigger_time'])}  app {e['acl']['app']}  severity {c.get('severity')}  rows {len(rows)}")
    for r in rows:
        print("  result: " + "  ".join(f"{k}={v}" for k, v in r.items() if not k.startswith("_")))
        print(f"  shared fields present: {[k for k in SHARED if r.get(k)]}  missing: {[k for k in SHARED if not r.get(k)]}")
        # event_id formula unchanged: md5(src . "|" . first_seen), first_seen as the epoch string stats gave it
        ev = S.search(f'index=lab_victim sourcetype="lab:victim:sshd" "Failed password" "{user}" '
                      '| stats earliest(_time) AS f | eval f=tostring(f)', earliest=str(int(t0) - 60))
        if ev:
            want = hashlib.md5(f"{r.get('src')}|{ev[0]['f']}".encode()).hexdigest()
            print(f"  recomputed md5(src|first_seen) = {want}  matches event_id: {want == r.get('event_id')}")

print("\n-- waiting until the burst has left the 5-minute window, then Splunk's history")
time.sleep(max(0, t0 + 6.5 * 60 - time.time()))
since = f"{int(t0) - 30}"
a = S.search(f'index=_audit action=alert_fired ss_name="{NAME}" | eval t=_time | table t ss_app severity sid',
             earliest=since)
s = S.search(f'index=_internal sourcetype=scheduler savedsearch_name="{NAME}" | eval t=_time '
             '| table t scheduled_time app user result_count fired suppressed | sort 0 t', earliest=since)
print(f"_audit alert_fired since the burst: {len(a)}")
for r in a:
    print(f"  {iso(r['t'])}  app {r['ss_app']}  severity {r['severity']}")
print(f"scheduler.log runs since the burst: {len(s)}; fired {sum(r.get('fired') == '1' for r in s)}; "
      f"suppressed {sum(r.get('suppressed') == '1' for r in s)}; users {sorted({r.get('user') for r in s})}")
for r in s:
    if r.get("result_count") not in (None, "0"):
        print(f"  scheduled {iso(r['scheduled_time'])}  results {r['result_count']}  fired {r['fired']}  "
              f"suppressed {r['suppressed']}")
print(f"\n== done {iso(time.time())}")
