"""M2 session 5 close: remove the Splunk Web copies of the three monitors (search app, owner admin), which are being
captured into the lab app (default/savedsearches.conf, placed while Splunk is stopped and loaded at the next start).
Their stanzas as written were recorded first (s5-close-capture.txt). Also records the threshold history of
lab_clock_skew from Splunk's configuration tracker. Run with python3 -B."""
import datetime as dt, json, os, subprocess, sys, time
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import s1lib as S  # noqa: E402

def utc(e=None): return dt.datetime.fromtimestamp(time.time() if e is None else float(e), dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-4] + "Z"
def p(*a): print(S.mask(" ".join(str(x) for x in a)), flush=True)
MON = ["lab_clock_skew", "lab_source_silent", "lab_firewall_config_change"]
p(f"== remove the Splunk Web copies of the monitors, {utc()}")

p("\n== lab_clock_skew threshold history (Splunk configuration tracker, search/local/savedsearches.conf)")
for r in S.search('index=_configtracker data.path=*search/local/savedsearches.conf | spath data.changes{} output=ch | mvexpand ch '
                  '| spath input=ch stanza | search stanza="lab_clock_skew" | spath input=ch properties{} output=pr | mvexpand pr '
                  '| spath input=pr | search name="search" | eval t=_time | table t old_value new_value', "-3d", "now"):
    old = (r.get("old_value") or "").replace("\n", " ")
    new = (r.get("new_value") or "").replace("\n", " ")
    def cut(s):
        i = s.find("| where"); return s[i:i + 32] if i >= 0 else (s[:40] or "(none)")
    p(f"  {utc(r['t'])}  search: {cut(old)}  ->  {cut(new)}")

def defs(name):
    st, d = S.rest("GET", "/servicesNS/-/-/saved/searches", {"output_mode": "json", "count": "0", "search": f'name="{name}"'})
    return [e for e in json.loads(d).get("entry", []) if e["name"] == name] if st == 200 else None
def on_disk(name):
    r = subprocess.run(["docker", "exec", "-u", "splunk", "m1-splunk", "bash", "-c",
                        f"grep -rl --include=savedsearches.conf '^\\[{name}\\]' /opt/splunk/etc/apps /opt/splunk/etc/users 2>/dev/null"],
                       capture_output=True, text=True)
    return [l for l in r.stdout.splitlines() if l.strip()]

for name in MON:
    ents = defs(name)
    p(f"\n== {name}: before: REST {len(ents)} {[(e['acl'].get('app'), e['acl'].get('owner')) for e in ents]}; on disk {on_disk(name)}")
    if len(ents) != 1 or ents[0]["acl"].get("app") != "search" or ents[0]["acl"].get("owner") != "admin":
        p("  not exactly one Splunk Web copy (search app, owner admin): left alone"); continue
    st, d = S.rest("DELETE", f"/servicesNS/admin/search/saved/searches/{name}")
    p(f"  {utc()}  DELETE /servicesNS/admin/search/saved/searches/{name} -> HTTP {st}")
    time.sleep(1)
    p(f"  after: REST {len(defs(name))}; on disk {on_disk(name)}")
p(f"\n== lab app definitions still loaded: " + ", ".join(f"{n} {len(defs(n))}" for n in ("lab_ssh_bruteforce", "lab_bad_ip_contact")))
p(f"== finished {utc()}")
