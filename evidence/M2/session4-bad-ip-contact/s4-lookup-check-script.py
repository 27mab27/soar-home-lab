"""M2 session 4: the known-bad address lookup lab_bad_ips. Read-only checks, no network traffic:
  1. the definition and the table file as the Search app sees them (REST under servicesNS/nobody/search)
  2. btool: which file each setting comes from
  3. | inputlookup lab_bad_ips run in the Search app: expect 2 rows
  4. exact match, with makeresults only: a listed address matches; a prefix, a longer address and a
     different case/whitespace form do not
usage: s4-lookup-check-script.py
"""
import datetime, json, os, subprocess, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import s1lib as S  # noqa: E402

print(f"== lab_bad_ips checks at {datetime.datetime.now(datetime.timezone.utc):%Y-%m-%dT%H:%M:%SZ}")


def search_in_search_app(spl):
    st, data = S.rest("POST", "/servicesNS/admin/search/search/jobs/export",
                      {"search": spl, "output_mode": "json", "earliest_time": "-1m", "latest_time": "now"}, timeout=120)
    if st != 200:
        raise RuntimeError(f"HTTP {st}: {data[:200]}")
    return [json.loads(l)["result"] for l in data.splitlines() if l.strip() and "result" in json.loads(l)]


print("\n-- 1. REST from the Search app's context")
for path in ("/servicesNS/nobody/search/data/transforms/lookups/lab_bad_ips",
             "/servicesNS/nobody/search/data/lookup-table-files/lab_bad_ips.csv"):
    st, d = S.rest("GET", path, {"output_mode": "json"})
    print(f"GET {path}: HTTP {st}")
    if st == 200:
        e = json.loads(d)["entry"][0]
        c, a = e["content"], e["acl"]
        print(f"   app={a.get('app')} owner={a.get('owner')} sharing={a.get('sharing')} "
              f"perms.read={a.get('perms', {}).get('read')}")
        for k in ("filename", "match_type", "case_sensitive_match", "max_matches", "fields_list", "type"):
            if k in c:
                print(f"   {k} = {c.get(k)!r}")
        if "eai:data" in c:
            print(f"   file = {c['eai:data'].replace('/opt/splunk/', '$SPLUNK_HOME/')}")
# every definition and file named like it, in any app (no duplicates)
for path in ("/servicesNS/-/-/data/transforms/lookups", "/servicesNS/-/-/data/lookup-table-files"):
    st, d = S.rest("GET", path, {"output_mode": "json", "count": "0"})
    names = [(e["name"], e["acl"]["app"]) for e in json.loads(d)["entry"] if "bad_ip" in e["name"]]
    print(f"all apps, {path.rsplit('/', 1)[1]} named *bad_ip*: {names}")

print("\n-- 2. btool transforms list lab_bad_ips --debug")
r = subprocess.run(["docker", "exec", "-u", "splunk", "m1-splunk", "/opt/splunk/bin/splunk", "btool", "transforms",
                    "list", "lab_bad_ips", "--debug"], capture_output=True, text=True)
for line in (r.stdout + r.stderr).splitlines():
    if "system/default" not in line:  # Splunk's own defaults omitted; the stanza and lab-app lines kept
        print("  " + line.replace("/opt/splunk/", "$SPLUNK_HOME/"))

print("\n-- 3. | inputlookup lab_bad_ips  (Search app)")
rows = search_in_search_app("| inputlookup lab_bad_ips")
print(f"rows: {len(rows)}")
for r in rows:
    print(f"  ip={r.get('ip')}  list_source={r.get('list_source')}  note={r.get('note')}")

print("\n-- 4. exact match (makeresults only, nothing sent anywhere)")
tests = ["198.51.100.23", "203.0.113.66", "198.51.100.2", "198.51.100.230", " 198.51.100.23", "203.0.113.6"]
spl = ('| makeresults count=' + str(len(tests)) + ' | streamstats count AS n '
       '| eval ip=case(' + ", ".join(f'n={i + 1}, "{t}"' for i, t in enumerate(tests)) + ') '
       '| lookup lab_bad_ips ip OUTPUT list_source note | eval matched=if(isnull(note), "no", "yes") '
       '| table n ip matched note')
for r in search_in_search_app(spl):
    print(f"  ip={json.dumps(r.get('ip'))}  matched={r.get('matched')}  note={r.get('note', '')}")
