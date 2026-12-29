"""M2 session 3b, item 1: every saved search named lab_ssh_bruteforce, across all apps and owners.
Two independent views: Splunk's REST list (servicesNS/-/-, every app and owner the admin can see, with
its ACL), and the .conf files on disk that hold a [lab_ssh_bruteforce] stanza (users' and apps' local and
default). Read-only. usage: s3b-dupes-script.py
"""
import datetime, json, os, subprocess, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import s1lib as S  # noqa: E402

NAME = "lab_ssh_bruteforce"
print(f"== saved searches named {NAME} at {datetime.datetime.now(datetime.timezone.utc):%Y-%m-%dT%H:%M:%SZ}")

st, data = S.rest("GET", "/servicesNS/-/-/saved/searches",
                  {"output_mode": "json", "count": "0", "search": f'name="{NAME}"', "listDefaultActionArgs": "false"})
print(f"REST /servicesNS/-/-/saved/searches HTTP {st}")
entries = [e for e in json.loads(data).get("entry", []) if e["name"] == NAME] if st == 200 else []
print(f"REST entries with this exact name: {len(entries)}")
KEYS = ["is_scheduled", "disabled", "cron_schedule", "dispatch.earliest_time", "dispatch.latest_time",
        "alert.track", "alert.digest_mode", "alert.suppress", "alert.suppress.fields", "alert.suppress.period",
        "alert.severity", "alert_type", "alert_comparator", "alert_threshold", "next_scheduled_time"]
for i, e in enumerate(entries, 1):
    acl, c = e["acl"], e["content"]
    print(f"\n[{i}] app={acl.get('app')} owner={acl.get('owner')} sharing={acl.get('sharing')} "
          f"id={e['id'].replace('https://127.0.0.1:8089', '')}")
    for k in KEYS:
        print(f"    {k} = {c.get(k)}")

print("\n== .conf files on disk with a [lab_ssh_bruteforce] stanza (inside the container)")
r = subprocess.run(["docker", "exec", "-u", "splunk", "m1-splunk", "bash", "-c",
                    f"grep -rl --include=savedsearches.conf '^\\[{NAME}\\]' /opt/splunk/etc/apps /opt/splunk/etc/users "
                    "/opt/splunk/etc/system 2>/dev/null"], capture_output=True, text=True)
files = [l for l in r.stdout.splitlines() if l.strip()]
print(f"files: {len(files)}")
for f in files:
    print(f"  {f}")

print("\n== btool: which file each setting of the merged definition comes from")
r = subprocess.run(["docker", "exec", "-u", "splunk", "m1-splunk", "/opt/splunk/bin/splunk", "btool",
                    "savedsearches", "list", NAME, "--debug"], capture_output=True, text=True)
print((r.stdout + r.stderr).rstrip() or "(no output)")
