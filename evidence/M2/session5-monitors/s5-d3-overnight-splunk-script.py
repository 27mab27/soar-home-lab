"""D3 overnight idle verification, READ-ONLY: Splunk searches (export) and REST GETs only. Nothing is
dispatched as a saved search, nothing is written to Splunk's configuration."""
import collections, datetime, json, os, statistics, sys, time
sys.path.insert(0, os.path.expanduser("~/VMs/m2-evidence"))
import s1lib as S

def ep(s):
    return datetime.datetime.strptime(s, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=datetime.timezone.utc).timestamp()
def utc(t):
    t = float(t)
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + f".{int(round((t % 1) * 1000)) % 1000:03d}Z"
def hm(t):
    return time.strftime("%H:%M:%S", time.gmtime(float(t)))
def p(*a):
    print(S.mask(" ".join(str(x) for x in a)))
def q(spl, e, l):
    return S.search(spl, f"{float(e):.3f}", f"{float(l):.3f}")

NAMES = ["lab_ssh_bruteforce", "lab_bad_ip_contact"]
T0 = ep("2026-12-29T19:01:10.778Z")      # end of the last test attempt (SSH burst, attacker clock)
NOW = time.time()
FIRST_RUN = (int(T0 // 60) + 1) * 60     # 19:02:00, the first scheduled run after T0
LAST_RUN = int(NOW // 60) * 60 - 60      # last minute whose run has surely finished
THROTTLE_END = {"lab_ssh_bruteforce": ep("2026-12-29T19:01:00.000Z") + 600,   # suppress src 10m
                "lab_bad_ip_contact": ep("2026-12-29T16:44:00.000Z") + 3600}  # suppress src,dest 60m
p("D3 window:", utc(T0), "->", utc(NOW), f"({(NOW - T0) / 3600:.2f} h)")
p("scheduled runs counted:", utc(FIRST_RUN), "..", utc(LAST_RUN))

# ---------------------------------------------------------------- 1. alerts
p("\n== 1a. Triggered Alerts (REST fired_alerts), every entry for the two detections")
st, d = S.rest("GET", "/servicesNS/-/-/alerts/fired_alerts/-", {"output_mode": "json", "count": "0"})
p("HTTP", st)
for e in sorted(json.loads(d).get("entry", []), key=lambda e: float(e["content"].get("trigger_time", 0))):
    c = e["content"]
    if c.get("savedsearch_name") in NAMES:
        tt = float(c.get("trigger_time", 0))
        p(f"  {utc(tt)}  {c.get('savedsearch_name'):<20} app {e['acl'].get('app')}  severity {c.get('severity')}"
          f"  {'IN WINDOW' if tt >= T0 else 'before window'}")
p("\n== 1b. _audit action=alert_fired, last 30 h (any saved search)")
for r in S.search("index=_audit action=alert_fired | eval t=_time | table t ss_name ss_app severity sid | sort t", "-30h", "now"):
    p(f"  {utc(r['t'])}  {r.get('ss_name')}  app {r.get('ss_app')}  severity {r.get('severity')}")

p("\n== 1c/2. scheduler log")
rows = q('index=_internal sourcetype=scheduler savedsearch_name IN ("lab_ssh_bruteforce","lab_bad_ip_contact") '
         '| table _time savedsearch_name app user status scheduled_time dispatch_time run_time result_count '
         'alert_actions fired suppressed reason log_level', FIRST_RUN - 300, NOW + 60)
for name in NAMES:
    rs = [r for r in rows if r.get("savedsearch_name") == name and r.get("scheduled_time")]
    win = [r for r in rs if FIRST_RUN <= float(r["scheduled_time"]) <= LAST_RUN]
    expected = (LAST_RUN - FIRST_RUN) // 60 + 1
    mins = collections.Counter(int(float(r["scheduled_time"])) for r in win)
    missing = [m for m in range(FIRST_RUN, LAST_RUN + 1, 60) if m not in mins]
    dupes = {m: n for m, n in mins.items() if n > 1}
    status = collections.Counter(r.get("status") for r in win)
    fired = sum(int(r.get("fired") or 0) for r in win)
    te = THROTTLE_END[name]
    sup_before = sum(int(r.get("suppressed") or 0) for r in win if float(r["scheduled_time"]) < te)
    sup_after = sum(int(r.get("suppressed") or 0) for r in win if float(r["scheduled_time"]) >= te)
    nonzero = [r for r in win if int(float(r.get("result_count") or 0)) > 0]
    srt = sorted(mins)
    gaps = [(a, b) for a, b in zip(srt, srt[1:]) if b - a > 120]
    disp = sorted(float(r["dispatch_time"]) for r in win if r.get("dispatch_time"))
    dgaps = [(a, b) for a, b in zip(disp, disp[1:]) if b - a > 120]
    rt = [float(r["run_time"]) for r in win if r.get("run_time")]
    delay = [float(r["dispatch_time"]) - float(r["scheduled_time"]) for r in win if r.get("dispatch_time")]
    p(f"\n  {name}: expected {expected}, logged {len(win)} (distinct minutes {len(mins)}), status {dict(status)}")
    p(f"    users {sorted(set(r.get('user') for r in win))}  apps {sorted(set(r.get('app') for r in win))}")
    p(f"    missing minutes {len(missing)}: {[hm(m) for m in missing[:20]]}   duplicates {len(dupes)}")
    p(f"    gaps > 120 s between scheduled times: {len(gaps)} {[(hm(a), hm(b)) for a, b in gaps[:10]]}")
    p(f"    gaps > 120 s between dispatch times:  {len(dgaps)} {[(hm(a), hm(b)) for a, b in dgaps[:10]]}")
    p(f"    fired {fired}; suppressed {sup_before + sup_after} = {sup_before} before throttle end {utc(te)}"
      f" + {sup_after} after")
    p(f"    runs with result_count > 0: {len(nonzero)}",
      [(hm(r['scheduled_time']), r.get('result_count'), r.get('suppressed'), r.get('fired')) for r in nonzero][:10])
    if rt:
        p(f"    run_time s: mean {statistics.mean(rt):.2f}, max {max(rt):.2f};"
          f" dispatch delay s: max {max(delay):.2f}")
    other = [r for r in win if r.get("status") != "success" or r.get("reason")]
    for r in other[:10]:
        p("    non-success:", hm(r["scheduled_time"]), r.get("status"), r.get("reason"))
    before = [r for r in rs if float(r["scheduled_time"]) < FIRST_RUN]
    for r in before:
        p(f"    (context, before window) scheduled {utc(r['scheduled_time'])} results {r.get('result_count')}"
          f" fired {r.get('fired')} suppressed {r.get('suppressed')}")
p("\n  scheduler/search WARN or ERROR lines in splunkd.log mentioning either detection:")
for r in q('index=_internal sourcetype=splunkd log_level IN (WARN,ERROR,FATAL) ("lab_ssh_bruteforce" OR "lab_bad_ip_contact")'
           ' | stats count by component log_level', T0, NOW):
    p("   ", r)
p("    (none)" if not q('index=_internal sourcetype=splunkd log_level IN (WARN,ERROR,FATAL) ("lab_ssh_bruteforce" OR '
                       '"lab_bad_ip_contact") | stats count | where count>0', T0, NOW) else "")

# ---------------------------------------------------------------- 3. the detections over the whole window
p("\n== 3. both detection searches over the full window (searches as loaded from the lab app)")
for name in NAMES:
    st, d = S.rest("GET", f"/servicesNS/nobody/lab_m1/saved/searches/{name}", {"output_mode": "json"})
    spl = json.loads(d)["entry"][0]["content"]["search"]
    res = q(spl, T0, NOW)
    p(f"  {name}: {len(res)} result rows", res[:5] if res else "")
for label, spl in [
        ("failed-password events (victim sshd)", 'index=lab_victim sourcetype="lab:victim:sshd" "Failed password" | stats count'),
        ("all victim sshd events", 'index=lab_victim sourcetype="lab:victim:sshd" | stats count'),
        ("all lab_victim events", 'index=lab_victim | stats count'),
        ("lookup matches on dstip (forward)", 'index=lab_fortigate subtype=forward | lookup lab_bad_ips ip AS dstip OUTPUT note '
                                               '| where isnotnull(note) | stats count'),
        ("lookup matches on srcip (forward, not detected by design)", 'index=lab_fortigate subtype=forward '
                                               '| lookup lab_bad_ips ip AS srcip OUTPUT note | where isnotnull(note) | stats count'),
        ("all forward traffic events", 'index=lab_fortigate subtype=forward | stats count')]:
    p(f"  {label}: {q(spl, T0, NOW)[0].get('count')}")
p("  forward traffic in the window, by flow:")
for r in q('index=lab_fortigate subtype=forward | stats count min(_time) AS first max(_time) AS last by srcip dstip dstport action '
           '| sort -count | head 15', T0, NOW):
    p(f"    {r.get('srcip')} -> {r.get('dstip')}:{r.get('dstport')} {r.get('action')}  count {r.get('count')}"
      f"  {hm(r['first'])}..{hm(r['last'])}")

# ---------------------------------------------------------------- 4. firewall log stream and victim forwarder
p("\n== 4a. firewall log stream (index=lab_fortigate), gaps between consecutive events")
ev = q('index=lab_fortigate | eval it=_indextime, t=_time | table t it type subtype logdesc', T0, NOW)
ev_t = sorted(float(r["t"]) for r in ev)
p(f"  events {len(ev)}; first {utc(ev_t[0]) if ev_t else '-'}; last {utc(ev_t[-1]) if ev_t else '-'}")
p("  by type/subtype:", dict(collections.Counter(f"{r.get('type')}/{r.get('subtype')}" for r in ev).most_common(10)))
p("  top logdesc:", collections.Counter(r.get("logdesc") for r in ev).most_common(8))
for label, series in [("event time", ev_t), ("index time", sorted(float(r["it"]) for r in ev))]:
    full = [T0] + series + [NOW]
    g = sorted(((b - a, a, b) for a, b in zip(full, full[1:])), reverse=True)
    over = [x for x in g if x[0] > 120]
    p(f"  {label}: gaps > 120 s: {len(over)}; longest {g[0][0]:.0f} s ({hm(g[0][1])}..{hm(g[0][2])});"
      f" median gap {statistics.median([x[0] for x in g]):.0f} s")
    if label == "event time":
        p("    ten longest:", [(f"{x[0]:.0f}s", hm(x[1]), hm(x[2])) for x in g[:10]])
        buckets = collections.Counter(min(int(x[0] // 60), 30) for x in over)
        p("    gaps > 120 s by length (min, 30 = 30+):", sorted(buckets.items()))
p("  events per hour:", [(hm(r["t"])[:5], r.get("count")) for r in
                          q('index=lab_fortigate | timechart span=1h count | eval t=_time', T0, NOW)])

p("\n== 5. relay counters vs Splunk (relay snapshot at check 19:00:38.14Z: accepted 27243)")
st = json.load(open(os.path.expanduser("~/.lab-session/relay-status.json")))
k = st["counters"]
p(f"  now ({st['written_utc']}): received {k['received']} accepted {k['accepted']} forwarded {k['forwarded_lines']}"
  f" queued {st['queue_lines']}; dropped: other senders {k['dropped_source']} {st.get('dropped_by_source')},"
  f" queue full {k['dropped_queue_full']}, empty {k['dropped_empty']}; send_failures {k['send_failures']}"
  f" unconfirmed {k['unconfirmed']} connect_failures {k['connect_failures']} not_ready {k['not_ready']}")
a0 = ep("2026-12-29T19:00:38.140Z")
n = q(f'index=lab_fortigate _index_earliest={a0:.3f} _index_latest={st["written_epoch"] + 5:.3f} | stats count',
      a0 - 7200, NOW + 120)[0]["count"]
p(f"  accepted since snapshot {k['accepted'] - 27243}; indexed in lab_fortigate in the same index-time span {n}")

p("\n== 4b. victim forwarder (9997): tcpin_connections metrics and the forwarder's own logs")
tc = q('index=_internal source=*metrics.log* group=tcpin_connections '
       '| eval t=_time | table t sourceIp sourceHost hostname connectionType fwdType ssl kb', T0, NOW)
byc = collections.defaultdict(list)
for r in tc:
    byc[(r.get("hostname") or r.get("sourceHost"), r.get("sourceIp"), r.get("connectionType"), r.get("fwdType"))].append(
        float(r["t"]))
for key, tl in byc.items():
    tl.sort(); full = [T0] + tl + [NOW]
    g = sorted(((b - a, a, b) for a, b in zip(full, full[1:])), reverse=True)
    p(f"  {key}: reports {len(tl)} {hm(tl[0])}..{hm(tl[-1])}; gaps > 120 s: {sum(1 for x in g if x[0] > 120)};"
      f" longest {g[0][0]:.0f} s ({hm(g[0][1])}..{hm(g[0][2])})")
vi = q('index=_internal host=victim | eval it=_indextime, t=_time | table t it source', T0, NOW)
vt = sorted(float(r["t"]) for r in vi)
if vt:
    full = [T0] + vt + [NOW]
    g = sorted(((b - a, a, b) for a, b in zip(full, full[1:])), reverse=True)
    p(f"  index=_internal host=victim: events {len(vi)}; gaps > 120 s: {sum(1 for x in g if x[0] > 120)};"
      f" longest {g[0][0]:.0f} s ({hm(g[0][1])}..{hm(g[0][2])}); sources {collections.Counter(r['source'] for r in vi).most_common(4)}")
else:
    p("  index=_internal host=victim: no events")
p("  9997 connection events in splunkd.log (TcpInputProc / TcpInputConfig / SSL):")
for r in q('index=_internal sourcetype=splunkd (component=TcpInputProc OR component=TcpInputConfig OR component=SSLCommon) '
           '| stats count min(_time) AS first max(_time) AS last by component log_level', T0, NOW):
    p("   ", r.get("component"), r.get("log_level"), r.get("count"), hm(r["first"]), "..", hm(r["last"]))

# ---------------------------------------------------------------- 6. clocks, passively, from the data
p("\n== 6. clock offsets seen in the data (index time has 1 s resolution)")
p("  victim (forwarder _internal, victim clock): per hour, _indextime - _time  [negative = victim ahead]")
for r in q('index=_internal host=victim | eval lag=_indextime-_time | bin _time span=1h '
           '| stats count min(lag) AS min median(lag) AS med by _time | eval t=_time', T0, NOW):
    p(f"    {hm(r['t'])[:5]}  n {r['count']:>5}  min {float(r['min']):+7.2f}  median {float(r['med']):+7.2f}")
p("  FortiGate (eventtime): per hour, _indextime - eventtime  [negative = FortiGate ahead]")
for r in q('index=lab_fortigate eventtime=* | eval et=if(len(eventtime)>=19, eventtime/1000000000, '
           'if(len(eventtime)>=16, eventtime/1000000, eventtime)) | eval lag=_indextime-et | bin _time span=1h '
           '| stats count min(lag) AS min median(lag) AS med max(lag) AS max by _time | eval t=_time', T0, NOW):
    p(f"    {hm(r['t'])[:5]}  n {r['count']:>5}  min {float(r['min']):+7.2f}  median {float(r['med']):+7.2f}"
      f"  max {float(r['max']):+7.2f}")
p("  FortiGate time events in the window:",
  q('index=lab_fortigate type=event (logdesc="*time*" OR logdesc="*NTP*" OR msg="*time*") | stats count by logdesc', T0, NOW))

# ---------------------------------------------------------------- 8. Splunk health
p("\n== 8. Splunk health")
st, d = S.rest("GET", "/services/server/info", {"output_mode": "json"})
c = json.loads(d)["entry"][0]["content"]
p(f"  version {c.get('version')}  startup_time {utc(c.get('startup_time'))}  uptime {(NOW - float(c.get('startup_time'))) / 3600:.2f} h"
  f"  health_info {c.get('health_info')}")
st, d = S.rest("GET", "/services/server/health/splunkd/details", {"output_mode": "json"})
def walk(node, path=""):
    for name, sub in (node.get("features") or {}).items():
        h = sub.get("health")
        if h != "green":
            p(f"    not green: {path}/{name} = {h}  {[r.get('reason') for r in (sub.get('reasons') or {}).values()][:2] if isinstance(sub.get('reasons'), dict) else ''}")
        walk(sub, f"{path}/{name}")
hd = json.loads(d)["entry"][0]["content"]
p(f"  splunkd health (REST): {hd.get('health')}")
walk(hd)
p("  restart markers in splunkd.log in the window:",
  q('index=_internal source=*splunkd.log* ("Splunkd starting" OR "Shutting down splunkd" OR "Shutdown complete") | stats count',
    T0, NOW)[0].get("count"))
p("  splunkd.log ERROR/FATAL/WARN in the window, by component:")
for r in q('index=_internal source=*splunkd.log* log_level IN (ERROR,FATAL,WARN) | stats count by log_level component '
           '| sort -count | head 15', T0, NOW):
    p(f"    {r['log_level']:<5} {r['component']:<32} {r['count']}")
p("  'Too many open files' in the window:",
  q('index=_internal "Too many open files" | stats count', T0, NOW)[0].get("count"))
p("  blocked queues (metrics.log blocked=true):",
  q('index=_internal source=*metrics.log* group=queue blocked=true | stats count by name', T0, NOW) or "none")
p("  instrument-resource-usage helper open files (fd_used), per 2 h:")
for r in q('index=_introspection component=PerProcess "instrument-resource-usage" | bin _time span=2h '
           '| stats max(data.fd_used) AS fd by _time | eval t=_time', T0 - 7200, NOW):
    p(f"    {utc(r['t'])[5:16]}  {r.get('fd')}")
p("  Docker VM host-wide, per 2 h (MB):")
for r in q('index=_introspection component=Hostwide | bin _time span=2h | stats max(data.mem) AS mem max(data.mem_used) AS used '
           'max(data.swap) AS swap max(data.swap_used) AS swap_used min(data.cpu_idle_pct) AS min_idle by _time | eval t=_time', T0, NOW):
    p(f"    {utc(r['t'])[5:16]}  mem {r.get('mem')}  used max {r.get('used')}  swap {r.get('swap')}  swap used max"
      f" {r.get('swap_used')}  cpu idle min {r.get('min_idle')}%")
p("  what started the splunkd children at 14:16:59Z (splunkd.log 14:16:55-14:17:05):")
for r in q('index=_internal source=*splunkd.log* | stats count by component | sort -count | head 6',
           ep("2026-12-30T14:16:55.000Z"), ep("2026-12-30T14:17:05.000Z")):
    p("   ", r.get("component"), r.get("count"))
p("\nfinished", utc(time.time()))
