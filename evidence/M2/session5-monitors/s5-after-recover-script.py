"""Session 5, after lab-session recover (2026-12-31T04:03:14-16Z). Read-only Splunk queries:
when and how the FortiGate clock came back, log ingestion, the victim clock, lab_clock_skew history, health."""
import collections, datetime as dt, json, os, sys, time
sys.path.insert(0, os.path.expanduser("~/VMs/m2-evidence"))
import s1lib as S

def ep(s): return dt.datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()
def utc(e): return dt.datetime.fromtimestamp(float(e), dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
def p(*a): print(S.mask(" ".join(str(x) for x in a)), flush=True)
def q(spl, e, l): return S.search(spl, f"{e:.3f}", f"{l:.3f}")

NOW = time.time()
W0 = ep("2026-12-30T16:40:00Z")        # just before recover attempt 2 (FortiGate then -785 s)
REC = ep("2026-12-31T04:03:16Z")       # recover attempt 3 set the victim clock (-12.1 s) at about this time
E0, E1 = W0 - 7200, NOW + 3600         # event-time bounds wide enough for a clock that was 785 s behind
ET = ('eval et=if(len(eventtime)>=19, eventtime/1000000000, if(len(eventtime)>=16, eventtime/1000000, eventtime)) '
      '| eval lag=_indextime-et')
p(f"read at Mac {utc(NOW)}; window by index time {utc(W0)} .. now")

p("\n== 1. FortiGate lag (_indextime - eventtime) per 30 min of index time  [positive = FortiGate behind]")
for r in q(f'index=lab_fortigate _index_earliest={W0:.0f} eventtime=* | {ET} | eval it=floor(_indextime/1800)*1800 '
           '| stats count min(lag) AS mn median(lag) AS med max(lag) AS mx by it | sort it', E0, E1):
    p(f"  {utc(r['it'])}  n {r['count']:>5}  min {float(r['mn']):+8.2f}  median {float(r['med']):+8.2f}  max {float(r['mx']):+8.2f}")

p("\n== 2. the step: last event more than 100 s behind, first event after it")
lb = q(f'index=lab_fortigate _index_earliest={W0:.0f} eventtime=* | {ET} | where abs(lag)>100 '
       '| stats count max(_indextime) AS last_it', E0, E1)[0]
p("  events >100 s off since window start:", lb.get("count"), " last indexed at", utc(lb["last_it"]) if lb.get("last_it") else "-")
if lb.get("last_it"):
    li = float(lb["last_it"])
    p("  events indexed from 3 min before to 10 min after that:")
    for r in q(f'index=lab_fortigate _index_earliest={li - 180:.0f} _index_latest={li + 600:.0f} eventtime=* | {ET} '
               '| eval it=_indextime | sort 0 it | table it et lag type subtype logid logdesc action user ui msg | head 60', E0, E1):
        p(f"    idx {utc(r['it'])[11:]}  ev {utc(r['et'])[11:]}  lag {float(r['lag']):+8.2f}  {r.get('type')}/{r.get('subtype')}"
          f"  {r.get('logid')}  {r.get('logdesc')}  {r.get('action') or ''} {r.get('user') or ''} {r.get('ui') or ''}"
          f"  {(r.get('msg') or '')[:110]}")

p("\n== 3. FortiGate index-time gaps > 60 s since window start (a reboot or a stall would show here)")
its = sorted(float(r["it"]) for r in q(f'index=lab_fortigate _index_earliest={W0:.0f} | eval it=_indextime | table it', E0, E1))
full = [W0] + its + [NOW]
gaps = [(b - a, a, b) for a, b in zip(full, full[1:]) if b - a > 60]
p(f"  events {len(its)}; gaps > 60 s: {len(gaps)}")
for g in sorted(gaps, reverse=True)[:10]:
    p(f"    {g[0]:7.0f} s  {utc(g[1])} .. {utc(g[2])}")

p("\n== 4. FortiGate non-traffic events since window start (except performance statistics), by logid")
for r in q(f'index=lab_fortigate _index_earliest={W0:.0f} type=event NOT logdesc="System performance statistics" '
           '| stats count min(_indextime) AS f max(_indextime) AS l by subtype logid logdesc | sort f', E0, E1):
    p(f"  {r.get('subtype'):<8} {r.get('logid')}  {r.get('logdesc'):<45} n {r['count']:>4}  {utc(r['f'])} .. {utc(r['l'])}")
p("  each system event (up to 40):")
for r in q(f'index=lab_fortigate _index_earliest={W0:.0f} type=event subtype=system NOT logdesc="System performance statistics" '
           f'| {ET} | eval it=_indextime | sort 0 it | table it lag logid logdesc action user ui status msg cfgpath cfgattr | head 40', E0, E1):
    p(f"    idx {utc(r['it'])}  lag {float(r['lag']) if r.get('lag') else float('nan'):+8.2f}  {r.get('logid')} {r.get('logdesc')}"
      f" | {r.get('action') or ''} {r.get('user') or ''} {r.get('ui') or ''} {r.get('status') or ''}"
      f" | {(r.get('msg') or '')[:120]} {r.get('cfgpath') or ''} {(r.get('cfgattr') or '')[:80]}")

p("\n== 5. latest FortiGate performance-statistics event (raw, serial masked)")
for r in q('index=lab_fortigate logdesc="System performance statistics" | head 1 | table _raw', NOW - 900, E1):
    p("  ", r.get("_raw"))

p("\n== 6. FortiGate events indexed since the recover run: count, lag")
for r in q(f'index=lab_fortigate _index_earliest={REC - 600:.0f} eventtime=* | {ET} | eval alag=abs(lag), it=floor(_indextime/60)*60 '
           '| stats count median(lag) AS med max(alag) AS mx by it | sort it', E0, E1):
    p(f"  {utc(r['it'])[11:]}  n {r['count']:>4}  median {float(r['med']):+6.2f}  max|lag| {float(r['mx']):6.2f}")

p("\n== 7. victim forwarder (index=_internal host=victim) lag per 30 min of index time  [negative = victim ahead]")
for r in q(f'index=_internal host=victim _index_earliest={W0:.0f} | eval lag=_indextime-_time, it=floor(_indextime/1800)*1800 '
           '| stats count median(lag) AS med min(lag) AS mn by it | sort it', E0, E1):
    p(f"  {utc(r['it'])}  n {r['count']:>5}  median {float(r['med']):+7.2f}  min {float(r['mn']):+7.2f}")
p("  per minute around the correction:")
for r in q(f'index=_internal host=victim _index_earliest={REC - 300:.0f} | eval lag=_indextime-_time, it=floor(_indextime/60)*60 '
           '| stats count median(lag) AS med min(lag) AS mn max(lag) AS mx by it | sort it', E0, E1):
    p(f"    {utc(r['it'])[11:]}  n {r['count']:>4}  median {float(r['med']):+7.2f}  min {float(r['mn']):+7.2f}  max {float(r['mx']):+7.2f}")
tc = q('index=_internal source=*metrics.log* group=tcpin_connections | eval t=_time | table t hostname sourceHost sourceIp', W0, NOW)
tl = sorted(float(r["t"]) for r in tc if (r.get("hostname") or r.get("sourceHost")) == "victim")
if tl:
    full = [W0] + tl + [NOW]
    g = sorted(((b - a, a, b) for a, b in zip(full, full[1:])), reverse=True)
    p(f"  tcpin_connections reports for victim: {len(tl)}, last {utc(tl[-1])}; gaps > 120 s: {sum(1 for x in g if x[0] > 120)};"
      f" longest {g[0][0]:.0f} s ({utc(g[0][1])} .. {utc(g[0][2])})")
else:
    p("  tcpin_connections reports for victim: none", collections.Counter((r.get('hostname'), r.get('sourceHost')) for r in tc))

p("\n== 8. lab_clock_skew: scheduler runs since 16:30Z, grouped by outcome")
rows = q('index=_internal sourcetype=scheduler savedsearch_name=lab_clock_skew | eval st=scheduled_time '
         '| table st status result_count suppressed fired alert_actions run_time', ep("2026-12-30T16:30:00Z"), NOW)
rows.sort(key=lambda r: float(r["st"]))
p(f"  runs {len(rows)}; status {dict(collections.Counter(r.get('status') for r in rows))}")
grp = []
for r in rows:
    k = (r.get("status"), r.get("result_count"), r.get("suppressed") or "0", r.get("fired") or "0")
    if grp and grp[-1][0] == k: grp[-1][2] = r["st"]; grp[-1][3] += 1
    else: grp.append([k, r["st"], r["st"], 1])
for k, a, b, n in grp:
    p(f"    {utc(a)} .. {utc(b)}  runs {n:>3}  status {k[0]}  results {k[1]}  suppressed {k[2]}  fired {k[3]}")
sched = [float(r["st"]) for r in rows]
exp = int((NOW - ep("2026-12-30T16:35:00Z")) // 300) + 1
p(f"  expected */5 runs from 16:35:00Z to now: {exp}; seen {len(sched)}")
p("  Triggered Alerts (REST) for lab_clock_skew, with each job's rows if the job still exists:")
st, d = S.rest("GET", "/servicesNS/-/-/alerts/fired_alerts/lab_clock_skew", {"output_mode": "json", "count": "0"})
ents = json.loads(d).get("entry", []) if st == 200 else []
p(f"    HTTP {st}; entries {len(ents)}")
for e in sorted(ents, key=lambda e: float(e["content"].get("trigger_time", 0))):
    c = e["content"]; sid = c.get("sid")
    s2, d2 = S.rest("GET", f"/services/search/jobs/{sid}/results", {"output_mode": "json", "count": "0"})
    res = json.loads(d2).get("results", []) if s2 == 200 else f"HTTP {s2}"
    p(f"    {utc(c.get('trigger_time'))}  severity {c.get('severity')}  rows:",
      [(x.get("host"), x.get("median_lag"), x.get("events")) for x in res] if isinstance(res, list) else res)
p("  _audit alert_fired for lab_clock_skew:",
  [utc(r["t"]) for r in q('index=_audit action=alert_fired ss_name=lab_clock_skew | eval t=_time | table t | sort t',
                          ep("2026-12-30T16:30:00Z"), NOW)])

p("\n== 9. Splunk health")
st, d = S.rest("GET", "/services/server/info", {"output_mode": "json"})
c = json.loads(d)["entry"][0]["content"]
p(f"  version {c.get('version')}  startup_time {utc(c.get('startup_time'))}  uptime {(NOW - float(c.get('startup_time'))) / 3600:.2f} h")
st, d = S.rest("GET", "/services/server/health/splunkd/details", {"output_mode": "json"})
hd = json.loads(d)["entry"][0]["content"]
p(f"  splunkd health (REST): {hd.get('health')}")
def walk(node, path=""):
    for name, sub in (node.get("features") or {}).items():
        if sub.get("health") != "green":
            rs = sub.get("reasons")
            p(f"    not green: {path}/{name} = {sub.get('health')}  "
              f"{[x.get('reason') for x in rs.values()][:2] if isinstance(rs, dict) else ''}")
        walk(sub, f"{path}/{name}")
walk(hd)
r = q('index=_introspection component=PerProcess "instrument-resource-usage" | stats latest(data.fd_used) AS fd latest(_time) AS t',
      NOW - 1800, NOW)
p("  instrument-resource-usage fd_used (latest):", r[0].get("fd") if r else "-", utc(r[0]["t"]) if r and r[0].get("t") else "")
p("  restart markers in splunkd.log since window start:",
  q('index=_internal source=*splunkd.log* ("Splunkd starting" OR "Shutting down splunkd") | stats count', W0, NOW)[0].get("count"))
p("\nfinished", utc(time.time()))
