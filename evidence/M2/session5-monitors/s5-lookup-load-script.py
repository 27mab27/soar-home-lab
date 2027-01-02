"""M2 session 5: load and check the lab_expected_sources lookup definition (user approved a live reload).
Reloads lookup definitions only if the new one is not visible by itself; then checks it from the Search app."""
import datetime as dt, json, os, sys, time
sys.path.insert(0, os.path.expanduser("~/VMs/m2-evidence"))
import s1lib as S

def utc(e=None): return dt.datetime.fromtimestamp(time.time() if e is None else float(e), dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")[:-4] + "Z"
def p(*a): print(S.mask(" ".join(str(x) for x in a)), flush=True)
NAME = "lab_expected_sources"

def definitions():
    st, d = S.rest("GET", "/servicesNS/-/-/data/transforms/lookups", {"output_mode": "json", "count": "0", "search": NAME})
    return st, [e for e in (json.loads(d).get("entry", []) if st == 200 else []) if e["name"] == NAME]

def show_defs(label):
    st, ents = definitions()
    p(f"  {label}: HTTP {st}; definitions named {NAME}: {len(ents)}")
    for e in ents:
        a, c = e["acl"], e["content"]
        p(f"    app {a.get('app')}  owner {a.get('owner')}  sharing {a.get('sharing')}  perms {a.get('perms')}"
          f"  filename {c.get('filename')}  match_type {c.get('match_type') or '(none)'}")
    return ents

def search_in_search_app(spl):
    st, data = S.rest("POST", "/servicesNS/admin/search/search/jobs/export",
                      {"search": spl, "output_mode": "json", "earliest_time": "-1m", "latest_time": "now"}, timeout=120)
    rows, msgs = [], []
    for line in data.splitlines():
        if line.strip():
            o = json.loads(line)
            if "result" in o: rows.append(o["result"])
            for m in o.get("messages", []) or []: msgs.append(f"{m.get('type')}: {m.get('text')}")
    return st, rows, msgs

p(f"== lab_expected_sources load, started {utc()} (live reload approved by the user)")
p("== 1. before any reload")
before = show_defs("definition (REST data/transforms/lookups)")
st, d = S.rest("GET", "/servicesNS/-/-/data/lookup-table-files", {"output_mode": "json", "count": "0", "search": NAME})
p(f"  lookup table file: HTTP {st};", [(e["name"], e["acl"].get("app"), e["acl"].get("sharing")) for e in json.loads(d).get("entry", [])] if st == 200 else "")

if before:
    p("== 2. reload: not needed, the definition is already visible; no reload made")
else:
    p(f"== 2. reload: definition not visible; one call at {utc()}: GET /servicesNS/nobody/lab_m1/data/transforms/lookups/_reload")
    st, d = S.rest("GET", "/servicesNS/nobody/lab_m1/data/transforms/lookups/_reload", {"output_mode": "json"})
    p(f"  HTTP {st}  {d[:200] if st != 200 else ''}")
    time.sleep(2)

p("== 3. after")
after = show_defs("definition (REST data/transforms/lookups)")
p("== 4. from the Search app (servicesNS/admin/search)")
for spl in (f"| inputlookup {NAME}", f"| inputlookup {NAME} | stats count", "| inputlookup lab_bad_ips | stats count"):
    st, rows, msgs = search_in_search_app(spl)
    p(f"  {spl}\n    HTTP {st}; rows {len(rows)}; messages {msgs or 'none'}")
    for r in rows: p("     ", {k: v for k, v in r.items() if not k.startswith("_")})
p("== 5. splunkd health and uptime")
st, d = S.rest("GET", "/services/server/health/splunkd", {"output_mode": "json"})
p("  health:", json.loads(d)["entry"][0]["content"].get("health") if st == 200 else f"HTTP {st}")
st, d = S.rest("GET", "/services/server/info", {"output_mode": "json"})
c = json.loads(d)["entry"][0]["content"]
p(f"  startup_time {utc(c.get('startup_time'))} (unchanged means no restart)")
p(f"== finished {utc()}")
