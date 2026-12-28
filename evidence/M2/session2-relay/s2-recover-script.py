"""M2 session 2, after the fd-leak crash (splunkd died 2026-12-27 06:08:39 UTC). Restarts Splunk alone (the relay keeps
running and holds its queue), waits for the relay to hand the queue over, then checks Splunk against the relay:
every line the relay forwarded since it started is indexed once (eventtime), the queued window in particular, and no
hour since the relay started is empty. Then the helper's fd count after the start.   usage: s2-recover-script.py REPO"""
import datetime, os, subprocess, sys, time
repo = sys.argv[1]
sys.path.insert(0, repo + "/tools/lab-session"); sys.path.insert(0, repo + "/tools"); sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lab_session as L, s1lib as S, s2lib as R  # noqa: E402

utc = lambda t: datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")  # noqa: E731
RELAY_START = datetime.datetime(2026, 12, 23, 20, 46, 44, tzinfo=datetime.timezone.utc).timestamp()
LAST_FORWARD = datetime.datetime(2026, 12, 27, 6, 8, 33, tzinfo=datetime.timezone.utc).timestamp()  # relay's last_forward before the crash

print(f"== recover at {utc(time.time())} UTC")
st0 = R.relay_status()
print("relay before:", st0["state"], "| queue", st0["queue_lines"], "lines", st0["queue_bytes"], "bytes | last_forward", st0["last_forward_utc"],
      "| counters", {k: st0["counters"][k] for k in ("received", "accepted", "forwarded_lines", "dropped_source", "dropped_queue_full", "send_failures", "unconfirmed")})
print("container before:", L.splunk_state())

t_stop = time.time()
rc1 = L.splunk_stop()
print(f"splunk-stop exit {rc1} (no 'Shutdown complete' line is expected: splunkd was already dead)")
if L.splunk_state().startswith("running"):
    sys.exit("container still running: not starting")
rc2 = L.splunk_start()
t_up = time.time()
print(f"splunk-start exit {rc2}; Splunk down {t_up - t_stop:.0f} s for this restart")
st = R.wait_relay_drained(300)
print("relay after:", st["state"], "| queue", st["queue_lines"], "| last_forward", st["last_forward_utc"], "| last_error", repr(st["last_error"]))
d = R.delta(st0["counters"], st["counters"])
print("relay counter changes during the restart:", d)
time.sleep(30)  # let the last batch reach the index

fw = st["counters"]["forwarded_lines"]
print(f"\n== Splunk against the relay (all lines since the relay started, {utc(RELAY_START)} UTC)")
q = 'index=lab_fortigate | rex "eventtime=(?<et>\\d+)" | stats count dc(et) as distinct_eventtime count(et) as with_eventtime values(source) as source values(sourcetype) as sourcetype values(host) as host'
r = S.search(q, earliest=str(int(RELAY_START)), latest="now")[0]
print(f"relay forwarded_lines (total since start): {fw}")
print(f"Splunk events: {r['count']}; with eventtime {r['with_eventtime']}; distinct eventtime {r['distinct_eventtime']}; "
      f"source {r['source']}; sourcetype {r['sourcetype']}; host {r['host']}")
print(f"difference relay - Splunk: {fw - int(r['count'])}; duplicates (events - distinct eventtime): {int(r['with_eventtime']) - int(r['distinct_eventtime'])}")

print(f"\n== the queued window (event time after the relay's last forward before the crash, {utc(LAST_FORWARD)} UTC)")
q = ('index=lab_fortigate | eval lag_h=round((_indextime-_time)/3600,1) | stats count min(_time) as first max(_time) as last '
     'min(_indextime) as first_idx max(_indextime) as last_idx max(lag_h) as max_lag_h')
r = S.search(q, earliest=str(int(LAST_FORWARD) + 1), latest="now")[0]
print(f"events {r['count']}: event times {utc(float(r['first']))} .. {utc(float(r['last']))}; indexed {utc(float(r['first_idx']))} .. "
      f"{utc(float(r['last_idx']))}; longest wait {r['max_lag_h']} h")
q = 'index=lab_fortigate | stats count'
before = S.search(q, earliest=str(int(LAST_FORWARD) + 1), latest=str(int(t_stop)))[0]["count"]
print(f"of those, event time before this restart began: {before} (relay queue before the restart: {st0['queue_lines']})")
lost_window = S.search(q, earliest=str(int(LAST_FORWARD) - 10), latest=str(int(LAST_FORWARD) + 1))[0]["count"]
print(f"events with event time in the 10 s before the crash's last forward: {lost_window}")

print("\n== hours with no firewall event since the relay started")
rows = S.search('index=lab_fortigate | timechart span=1h count', earliest=str(int(RELAY_START) // 3600 * 3600 + 3600), latest=str(int(time.time()) // 3600 * 3600))
counts = [int(x["count"]) for x in rows]
empty = [x["_time"][:13] for x in rows if int(x["count"]) == 0]
print(f"full hours {len(counts)}; min {min(counts)} max {max(counts)} per hour; empty hours {len(empty)}" + (f" {empty[:10]}" if empty else ""))

print("\n== victim's forwarder (lab_victim) across the outage")
r = S.search('index=lab_victim | stats count min(_indextime) as first_idx max(_indextime) as last_idx', earliest=str(int(LAST_FORWARD)), latest="now")[0]
print(f"lab_victim events with event time since the crash: {r['count']}" + (f"; indexed {utc(float(r['first_idx']))} .. {utc(float(r['last_idx']))}" if r.get("first_idx") else ""))
print("forwarder:", S.search('index=_internal source=*metrics.log* group=tcpin_connections | stats count latest(_time) as last values(connectionType) as type by hostname '
                             '| eval last=strftime(last,"%H:%M:%S")', earliest="-5m"))

print("\n== the leaking helper after the start (open files), and the Docker VM's file table")
out = subprocess.run(["docker", "exec", "-u", "splunk", "m1-splunk", "bash", "-c",
                      'p=$(pgrep -f "instrument-resource-usage" | head -1); echo "helper pid $p, open files $(ls /proc/$p/fd | wc -l)"; '
                      'echo "file-nr (allocated, free, max): $(cat /proc/sys/fs/file-nr)"'], capture_output=True, text=True)
print(out.stdout.strip(), out.stderr.strip())
print(f"== done at {utc(time.time())} UTC")
