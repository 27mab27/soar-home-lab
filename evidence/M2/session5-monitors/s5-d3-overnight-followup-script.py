"""READ-ONLY follow-up queries for the D3 check."""
import os, sys, time, datetime
sys.path.insert(0, os.path.expanduser("~/VMs/m2-evidence"))
import s1lib as S
def ep(s): return datetime.datetime.strptime(s, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=datetime.timezone.utc).timestamp()
def hm(t): return time.strftime("%H:%M:%S", time.gmtime(float(t)))
T0, NOW = ep("2026-12-29T19:01:10.778Z"), time.time()
q = lambda spl: S.search(spl, f"{T0:.3f}", f"{NOW:.3f}")
print("== Splunk WARN PipelineCpuUsageTracker (indexer only, host!=victim):")
for r in q('index=_internal source=*splunkd.log* host!=victim component=PipelineCpuUsageTracker log_level=WARN '
           '| eval t=_time | stats count min(t) AS first max(t) AS last values(host) AS host by message | head 3'):
    print("  ", r["count"], hm(r["first"]), "..", hm(r["last"]), r.get("host"), "|", S.mask(r.get("message"))[:200])
print("== indexer splunkd.log WARN+ by component (host!=victim):")
for r in q('index=_internal source=*splunkd.log* host!=victim log_level IN (WARN,ERROR,FATAL) | stats count by log_level component'):
    print("  ", r)
print("== victim forwarder splunkd.log WARN+ by component:")
for r in q('index=_internal source=*splunkd.log* host=victim log_level IN (WARN,ERROR,FATAL) | stats count by log_level component'):
    print("  ", r)
print("   (none)" if not q('index=_internal source=*splunkd.log* host=victim log_level IN (WARN,ERROR,FATAL) | stats count | where count>0') else "")
print("== victim forwarder health.log, non-green lines:")
for r in q('index=_internal host=victim source=*health.log* color!=green | stats count by node_path color'):
    print("  ", r)
print("   colors seen:", q('index=_internal host=victim source=*health.log* | stats count by color'))
print("== victim forwarder: monitored-file input (TailReader/TailingProcessor/WatchedFile) lines:")
for r in q('index=_internal host=victim source=*splunkd.log* (component=TailReader OR component=TailingProcessor OR component=WatchedFile) '
           '| stats count by log_level component'):
    print("  ", r)
print("== FortiGate 'System performance statistics' cadence (5-min heartbeat-like event):")
rs = q('index=lab_fortigate logdesc="System performance statistics" | eval t=_time | table t')
ts = sorted(float(r["t"]) for r in rs); full = [T0] + ts + [NOW]
g = sorted(((b - a, a, b) for a, b in zip(full, full[1:])), reverse=True)
print(f"   count {len(ts)} (expected about {(NOW - T0) / 300:.1f}); first {hm(ts[0])} last {hm(ts[-1])};"
      f" longest gap {g[0][0]:.0f} s ({hm(g[0][1])}..{hm(g[0][2])}); gaps > 310 s: {sum(1 for x in g[1:-1] if x[0] > 310)}"
      f" (edges excluded); min gap {min(x[0] for x in g[1:-1]):.0f} s")
print("== indexer-side SSL / 9997 accept errors (any component, message mentions 9997 or victim):")
print("  ", q('index=_internal source=*splunkd.log* host!=victim log_level IN (WARN,ERROR) ("9997" OR "victim") | stats count'))
