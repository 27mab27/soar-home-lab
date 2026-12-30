"""M2 session 4: the captured lab_bad_ip_contact as Splunk loaded it (search string read back over REST from the
lab app), run by hand over the user's alert tests (A1/A2 at 16:43-16:46Z, A3 unlisted at 16:45:29Z). Shows the
added `actions` field and the shared fields. A manual run raises no alert. Also: the lookup after the recreate.
usage: s4-action-check-script.py
"""
import datetime, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import s1lib as S  # noqa: E402

print(f"== at {datetime.datetime.now(datetime.timezone.utc):%Y-%m-%dT%H:%M:%SZ}")
st, d = S.rest("GET", "/servicesNS/nobody/lab_m1/saved/searches/lab_bad_ip_contact", {"output_mode": "json"})
spl = json.loads(d)["entry"][0]["content"]["search"]
print("loaded search (from Splunk, app lab_m1):")
for line in spl.splitlines():
    print("  | " + line)


def run(q, earliest, latest):
    st, data = S.rest("POST", "/servicesNS/admin/search/search/jobs/export",
                      {"search": q if q.lstrip().startswith("|") else "search " + q, "output_mode": "json",
                       "earliest_time": earliest, "latest_time": latest}, timeout=120)
    return [json.loads(l)["result"] for l in data.splitlines() if l.strip() and "result" in json.loads(l)]


# the user's tests, in epoch: 2026-12-29T16:40:00Z .. 16:50:00Z
E, L = "1798562400", "1798563000"
print("\nwindow 2026-12-29T16:40:00Z .. 16:50:00Z (the user's alert tests A1-A3)")
rows = run(spl, E, L)
print(f"rows: {len(rows)}")
for r in rows:
    print("  " + "  ".join(f"{k}={v}" for k, v in r.items() if not k.startswith("_")))
print("\nall firewall forward lines in that window to the two tested addresses, by dstip and action:")
for r in run('index=lab_fortigate subtype=forward (dstip=203.0.113.66 OR dstip=198.51.100.99) '
             '| stats count BY dstip action', E, L):
    print(f"  dstip={r['dstip']}  action={r['action']}  count={r['count']}")
print("\n| inputlookup lab_bad_ips (after the recreate):")
for r in run("| inputlookup lab_bad_ips", "-1m", "now"):
    print(f"  ip={r['ip']}  list_source={r['list_source']}  note={r['note']}")
