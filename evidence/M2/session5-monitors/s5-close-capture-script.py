"""M2 session 5 close, before the Splunk Web copies are removed and the lab stops. Read-only:
1. every definition of the lab's saved searches and lookups, across apps and owners (REST and on disk), with the
   on-disk stanza of each Splunk Web monitor as written (for capturing it into the lab app);
2. the clock-skew threshold;
3. each monitor's history: scheduler runs grouped by outcome, Triggered Alerts with their rows, _audit;
4. the source-silent test window: firewall lines per minute, the gap, the configuration events.
Run with python3 -B (no bytecode cache in the evidence folder)."""
import collections, datetime as dt, json, os, re, subprocess, sys, time
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import s1lib as S  # noqa: E402

def utc(e=None): return dt.datetime.fromtimestamp(time.time() if e is None else float(e), dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
def p(*a): print(S.mask(" ".join(str(x) for x in a)), flush=True)
def ep(s): return dt.datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()
MON = ["lab_clock_skew", "lab_source_silent", "lab_firewall_config_change"]
DET = ["lab_ssh_bruteforce", "lab_bad_ip_contact"]
NOW = time.time()
p(f"== M2 session 5 close capture at {utc(NOW)}")

p("\n== 1. saved-search definitions (all apps, all owners)")
for name in DET + MON:
    st, d = S.rest("GET", "/servicesNS/-/-/saved/searches", {"output_mode": "json", "count": "0", "search": f'name="{name}"'})
    ents = [e for e in json.loads(d).get("entry", []) if e["name"] == name] if st == 200 else []
    r = subprocess.run(["docker", "exec", "-u", "splunk", "m1-splunk", "bash", "-c",
                        f"grep -rl --include=savedsearches.conf '^\\[{name}\\]' /opt/splunk/etc/apps /opt/splunk/etc/users 2>/dev/null"],
                       capture_output=True, text=True)
    files = [l for l in r.stdout.splitlines() if l.strip()]
    p(f"  {name}: REST {len(ents)} " + "; ".join(f"[app {e['acl'].get('app')} owner {e['acl'].get('owner')} sharing {e['acl'].get('sharing')}"
                                               f" scheduled {e['content'].get('is_scheduled')} disabled {e['content'].get('disabled')}]" for e in ents)
      + f"; on disk {len(files)}: {files}")
p("\n  on-disk stanza of each Splunk Web monitor, as written:")
for name in MON:
    for f in ("/opt/splunk/etc/apps/search/local/savedsearches.conf",):
        r = subprocess.run(["docker", "exec", "-u", "splunk", "m1-splunk", "awk", f'/^\\[/{{p=($0=="[{name}]")}} p', f],
                           capture_output=True, text=True)
        p(f"  ---- [{name}] in {f} ----")
        for line in r.stdout.rstrip().splitlines(): p("  | " + line)

p("\n== 2. lookups (all apps, all owners)")
for kind, path in (("definition", "/servicesNS/-/-/data/transforms/lookups"), ("file", "/servicesNS/-/-/data/lookup-table-files")):
    st, d = S.rest("GET", path, {"output_mode": "json", "count": "0", "search": "lab_"})
    for e in json.loads(d).get("entry", []) if st == 200 else []:
        p(f"  {kind} {e['name']}: app {e['acl'].get('app')} owner {e['acl'].get('owner')} sharing {e['acl'].get('sharing')}")

p("\n== 3. lab_clock_skew threshold")
st, d = S.rest("GET", "/servicesNS/admin/search/saved/searches/lab_clock_skew", {"output_mode": "json"})
srch = json.loads(d)["entry"][0]["content"]["search"]
m = re.search(r"where\s+abs\(median_lag\)\s*>\s*(\d+)", srch)
p(f"  where clause: {m.group(0) if m else 'NOT FOUND'}  -> threshold {m.group(1) + ' s' if m else '?'}")
for r in S.search('index=_configtracker data.path=*savedsearches.conf | spath data.changes{}.stanza output=st '
                  '| search st IN ("lab_clock_skew","lab_source_silent","lab_firewall_config_change") | eval t=_time | table t st data.action', "-3d", "now"):
    p(f"  config tracker: {utc(r['t'])} {r.get('data.action')} [{r.get('st')}] in search/local/savedsearches.conf")

p("\n== 4. monitor history")
for name in MON:
    rows = S.search(f'index=_internal sourcetype=scheduler savedsearch_name={name} | eval st=scheduled_time '
                    '| table st status result_count suppressed fired', "-3d", "now")
    rows.sort(key=lambda r: float(r["st"]))
    p(f"\n  {name}: scheduler runs {len(rows)} ({utc(rows[0]['st'])} .. {utc(rows[-1]['st'])}); status {dict(collections.Counter(r.get('status') for r in rows))}")
    grp = []
    for r in rows:
        k = (r.get("result_count"), r.get("suppressed") or "0", r.get("fired") or "0")
        if grp and grp[-1][0] == k: grp[-1][2] = r["st"]; grp[-1][3] += 1
        else: grp.append([k, r["st"], r["st"], 1])
    for k, a, b, n in grp:
        p(f"    {utc(a)} .. {utc(b)}  runs {n:>3}  results {k[0]}  suppressed {k[1]}  fired {k[2]}")
    st, d = S.rest("GET", f"/servicesNS/-/-/alerts/fired_alerts/{name}", {"output_mode": "json", "count": "0"})
    ents = json.loads(d).get("entry", []) if st == 200 else []
    p(f"  Triggered Alerts: {len(ents)}")
    for e in sorted(ents, key=lambda e: float(e["content"]["trigger_time"])):
        c = e["content"]
        s2, d2 = S.rest("GET", f"/services/search/jobs/{c['sid']}/results", {"output_mode": "json", "count": "0"})
        res = json.loads(d2).get("results", []) if s2 == 200 else f"job results HTTP {s2}"
        p(f"    {utc(c['trigger_time'])}  severity {c.get('severity')}  rows:",
          [{k: v for k, v in x.items() if not k.startswith("_") or k == "_time"} for x in res] if isinstance(res, list) else res)
    au = S.search(f'index=_audit action=alert_fired ss_name={name} | eval t=_time | table t', "-3d", "now")
    p(f"  _audit alert_fired: {len(au)}")

p("\n== 5. the source-silent test window (index time, 04:20-04:40)")
a, b = ep("2026-12-31T04:20:00Z"), ep("2026-12-31T04:40:00Z")
for host_q, label in (('index=lab_fortigate', 'fgt.lab.internal'), ('index=_internal host=victim', 'victim')):
    its = sorted(float(r["it"]) for r in S.search(f'{host_q} _index_earliest={a:.0f} _index_latest={b:.0f} | eval it=_indextime | table it', f"{a - 7200:.0f}", f"{b + 3600:.0f}"))
    full = [a] + its + [b]
    g = max(((y - x, x, y) for x, y in zip(full, full[1:])), default=(0, a, b))
    p(f"  {label}: lines {len(its)}; longest gap {g[0]:.0f} s ({utc(g[1])} .. {utc(g[2])})")
p("  firewall configuration and system events in the window:")
for r in S.search(f'index=lab_fortigate type=event _index_earliest={a:.0f} _index_latest={b:.0f} NOT logdesc="System performance statistics" '
                  '| eval it=_indextime | sort 0 it | table it user ui action cfgpath cfgattr logid logdesc', f"{a - 7200:.0f}", f"{b + 3600:.0f}"):
    p(f"    {utc(r['it'])}  {r.get('logid')} {r.get('logdesc')} | {r.get('user') or ''} {r.get('ui') or ''} {r.get('action') or ''} {r.get('cfgpath') or ''} {r.get('cfgattr') or ''}")
p("  all firewall configuration events (cfgpath) since 2026-12-30T16:00Z:")
for r in S.search('index=lab_fortigate type=event subtype=system cfgpath=* | eval it=_indextime, et=_time | sort 0 it '
                  '| table it et user ui action cfgpath cfgobj cfgattr', "2026-12-30T14:00:00.000+00:00", "+1h"):
    p(f"    indexed {utc(r['it'])} event {utc(r['et'])}  {r.get('user')} {r.get('ui')} {r.get('action')} {r.get('cfgpath')} {r.get('cfgobj') or ''} | {r.get('cfgattr') or ''}")
p(f"\n== finished {utc()}")
