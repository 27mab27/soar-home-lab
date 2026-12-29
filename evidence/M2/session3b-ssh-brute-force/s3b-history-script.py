"""M2 session 3b: Splunk's own alert history for lab_ssh_bruteforce. Three sources, read-only:
  1. Triggered Alerts (REST alerts/fired_alerts): one entry per fired alert while alert.track=1, kept
     alert.expires (24h); each carries the sid of the run that fired, whose results hold event_id
  2. _audit action=alert_fired: Splunk's audit record of each fired alert (kept with the index)
  3. _internal scheduler.log: every scheduled run, with fired/suppressed/result_count
usage: s3b-history-script.py EARLIEST [LATEST]   (Splunk time modifiers or epoch)
"""
import datetime, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import s1lib as S  # noqa: E402

NAME = "lab_ssh_bruteforce"
earliest = sys.argv[1]
latest = sys.argv[2] if len(sys.argv) > 2 else "now"
u = lambda t: datetime.datetime.fromtimestamp(float(t), datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")[:-4] + "Z"  # noqa: E731
print(f"== alert history for {NAME}, window {earliest} .. {latest}, at {u(datetime.datetime.now().timestamp())}")

print("\n-- 1. Triggered Alerts (REST /servicesNS/-/-/alerts/fired_alerts/-)")
st, data = S.rest("GET", "/servicesNS/-/-/alerts/fired_alerts/-", {"output_mode": "json", "count": "0"})
fired = [e for e in json.loads(data).get("entry", []) if e["content"].get("savedsearch_name") == NAME] if st == 200 else []
print(f"HTTP {st}; entries for {NAME} (all retained): {len(fired)}")
for e in sorted(fired, key=lambda e: float(e["content"].get("trigger_time", 0))):
    c = e["content"]
    sid = c.get("sid")
    print(f"  trigger_time {u(c['trigger_time'])}  app {e['acl'].get('app')}  owner {e['acl'].get('owner')}  "
          f"severity {c.get('severity')}  sid {sid}")
    st2, d2 = S.rest("GET", f"/services/search/jobs/{sid}/results", {"output_mode": "json", "count": "0"})
    if st2 == 200:
        for r in json.loads(d2).get("results", []):
            print(f"      result: src={r.get('src')} failures={r.get('failures')} users={r.get('users')} "
                  f"first_seen={r.get('first_seen')} last_seen={r.get('last_seen')} event_id={r.get('event_id')}")
    else:
        print(f"      results HTTP {st2} (job expired?)")

print("\n-- 2. _audit action=alert_fired")
rows = S.search(f'index=_audit action=alert_fired ss_name="{NAME}" | eval t=_time '
                '| table t ss_app ss_user severity trigger_time sid | sort t', earliest=earliest, latest=latest)
print(f"rows: {len(rows)}")
for r in rows:
    print(f"  _time {u(r['t'])}  trigger_time {u(r['trigger_time'])}  app {r.get('ss_app')}  user {r.get('ss_user')}  "
          f"severity {r.get('severity')}  sid {r.get('sid')}")

print("\n-- 3. _internal scheduler.log runs (fired or with results)")
rows = S.search(f'index=_internal sourcetype=scheduler savedsearch_name="{NAME}" status=* '
                '| eval t=_time | table t app user scheduled_time dispatch_time run_time status result_count '
                'fired suppressed sid | sort t', earliest=earliest, latest=latest)
runs = len(rows)
interesting = [r for r in rows if r.get("fired") not in (None, "0") or r.get("suppressed") not in (None, "0")
               or r.get("result_count") not in (None, "0")]
print(f"scheduled runs in window: {runs}; fired: {sum(1 for r in rows if r.get('fired') == '1')}; "
      f"suppressed: {sum(1 for r in rows if r.get('suppressed') == '1')}; apps: "
      f"{sorted(set(r.get('app') for r in rows))}; users: {sorted(set(r.get('user') for r in rows))}")
for r in interesting:
    print(f"  scheduled {u(r['scheduled_time'])}  dispatched {u(r['dispatch_time'])}  run_time {r.get('run_time')} s  "
          f"logged {u(r['t'])}  app {r.get('app')}  user {r.get('user')}  status {r.get('status')}  "
          f"results {r.get('result_count')}  fired {r.get('fired')}  suppressed {r.get('suppressed')}")
