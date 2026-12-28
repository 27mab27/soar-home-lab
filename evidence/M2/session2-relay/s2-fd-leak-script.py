"""M2 session 2: evidence for the open-file leak that stopped splunkd on 2026-12-27 06:08:39 UTC. Read from Splunk's own
logs in the container (as the splunk user): the crash lines in splunkd.log, the silence after them, and the fd count
(data.fd_used) that Splunk's resource-usage helper logs for itself, per run, from introspection/resource_usage.log*.
Also the Docker VM's file table now.   usage: s2-fd-leak-script.py"""
import collections, datetime, json, subprocess

def sh(cmd):
    r = subprocess.run(["docker", "exec", "-u", "splunk", "m1-splunk", "bash", "-c", cmd], capture_output=True, text=True)
    return r.stdout

print(f"== fd leak evidence at {datetime.datetime.now(datetime.timezone.utc):%Y-%m-%d %H:%M:%S} UTC")
print(sh("echo \"Docker VM file table (allocated, free, max): $(cat /proc/sys/fs/file-nr)\"; "
         "echo \"splunk version: $(/opt/splunk/bin/splunk version 2>/dev/null | head -1)\"; uname -m").strip())

print("\n== splunkd.log: the crash (every line from 06:08:36 to 06:08:40 on 2026-12-27, first 200 characters)")
print(sh("grep -E '^12-27-2026 06:08:(3[6-9]|40)' /opt/splunk/var/log/splunk/splunkd.log | cut -c1-200").rstrip())
print("\n== splunkd.log: the last line before the restart, and the first line after it")
print(sh("grep -E '^12-2[7-8]-2026' /opt/splunk/var/log/splunk/splunkd.log | grep -v -E '^12-28-2026 (1[6-9]|2)' | tail -1 | cut -c1-160; "
         "grep -m1 -E '^12-28-2026 16' /opt/splunk/var/log/splunk/splunkd.log | cut -c1-160").rstrip())
print("\n== splunkd_stderr.log: starts and stops since 2026-12-23 20:00")
print(sh("awk '$1>=\"2026-12-23\"' /opt/splunk/var/log/splunk/splunkd_stderr.log | awk '$1\" \"$2>=\"2026-12-23 20:00\"' | cut -c1-160").rstrip())

print("\n== open files of Splunk's resource-usage helper, per run (data.fd_used, component PerProcess)")
raw = sh("cd /opt/splunk/var/log/introspection && cat $(ls -r resource_usage.log*)")
series = collections.defaultdict(list)
for line in raw.splitlines():
    try:
        j = json.loads(line)
    except ValueError:
        continue
    d = j.get("data", {})
    if j.get("component") == "PerProcess" and "fd_used" in d:
        t = datetime.datetime.strptime(j["datetime"][:19], "%m-%d-%Y %H:%M:%S")
        series[(d.get("pid"), d.get("process"), (d.get("args") or "")[:40])].append((t, int(d["fd_used"])))
print("processes that log fd_used:", sorted({k[1] + " " + repr(k[2]) for k in series}))
for k, v in sorted(series.items(), key=lambda kv: min(kv[1])[0]):
    v.sort()
    (t0, f0), (t1, f1) = v[0], v[-1]
    h = (t1 - t0).total_seconds() / 3600
    print(f"pid {k[0]}: {t0:%m-%d %H:%M} fd {f0} -> {t1:%m-%d %H:%M} fd {f1}  ({h:.1f} h"
          + (f", {(f1 - f0) / h:,.0f} fd/h" if h >= 0.2 else "") + f", {len(v)} samples)")
    if h >= 6:
        step = max(1, len(v) // 6)
        print("   samples:", ", ".join(f"{t:%m-%d %H:%M} {f}" for t, f in v[::step]))
print("\n== the helper now")
print(sh('p=$(pgrep -f instrument-resource-usage | head -1); echo "pid $p, started $(ps -o lstart= -p $p), open files $(ls /proc/$p/fd | wc -l)"').strip())
