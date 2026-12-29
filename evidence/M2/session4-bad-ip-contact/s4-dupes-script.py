"""M2 session 4: every saved search with the given names, across all apps and owners. Read-only. Two views:
Splunk's REST list (servicesNS/-/-, with ACL and the settings that matter), and the .conf files on disk
that hold the stanza. With --raw, also prints each on-disk stanza as written (for capturing it).
usage: s4-dupes-script.py [--raw] NAME [NAME ...]
"""
import datetime, json, os, subprocess, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import s1lib as S  # noqa: E402

args = sys.argv[1:]
raw = "--raw" in args
names = [a for a in args if a != "--raw"]
KEYS = ["is_scheduled", "disabled", "cron_schedule", "dispatch.earliest_time", "dispatch.latest_time",
        "alert.track", "alert.digest_mode", "alert.suppress", "alert.suppress.fields", "alert.suppress.period",
        "alert.severity", "alert_type", "alert_comparator", "alert_threshold", "next_scheduled_time"]
print(f"== saved searches at {datetime.datetime.now(datetime.timezone.utc):%Y-%m-%dT%H:%M:%SZ}: {names}")
for name in names:
    st, data = S.rest("GET", "/servicesNS/-/-/saved/searches",
                      {"output_mode": "json", "count": "0", "search": f'name="{name}"'})
    entries = [e for e in json.loads(data).get("entry", []) if e["name"] == name] if st == 200 else []
    print(f"\n#### {name}: REST entries (all apps, all owners): {len(entries)}  (HTTP {st})")
    for i, e in enumerate(entries, 1):
        acl, c = e["acl"], e["content"]
        print(f"[{i}] app={acl.get('app')} owner={acl.get('owner')} sharing={acl.get('sharing')} "
              f"id={e['id'].replace('https://127.0.0.1:8089', '')}")
        for k in KEYS:
            print(f"    {k} = {c.get(k)}")
    r = subprocess.run(["docker", "exec", "-u", "splunk", "m1-splunk", "bash", "-c",
                        f"grep -rl --include=savedsearches.conf '^\\[{name}\\]' /opt/splunk/etc/apps "
                        "/opt/splunk/etc/users 2>/dev/null"], capture_output=True, text=True)
    files = [l for l in r.stdout.splitlines() if l.strip()]
    print(f"on-disk .conf files with [{name}]: {len(files)}")
    for f in files:
        print(f"  {f}")
        if raw:
            r2 = subprocess.run(["docker", "exec", "-u", "splunk", "m1-splunk", "awk",
                                 f'/^\\[/{{p=($0=="[{name}]")}} p', f], capture_output=True, text=True)
            print("  ---- stanza as written ----")
            for line in r2.stdout.rstrip().splitlines():
                print("  | " + line)
