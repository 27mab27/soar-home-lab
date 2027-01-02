"""Overnight (D3) state read: READ-ONLY. Calls only lab_session's read functions (vm_status, read_*,
relay_check, relay_status); never check(), set_guest_clock(), start/stop or anything that writes."""
import os, subprocess, sys, time, json, re
REPO = "~/Learning SOAR with hands-on labs/soar-home-lab"
sys.path.insert(0, os.path.join(REPO, "tools", "lab-session"))
import lab_session as L

def mask(t):
    return re.sub(r"FGVM[A-Z0-9_]+", "<serial>", str(t))
def sh(cmd):
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    return (r.stdout + r.stderr).strip()
def utc(t):
    return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(t)) + f".{int((t % 1) * 1000):03d}Z"

print("read at Mac", utc(time.time()))
print("\n== VMs (UTM status)")
for vm in [L.FGT_VM] + L.GUESTS:
    print(f"  {vm:<16} {L.vm_status(vm)}")

print("\n== clocks vs Mac (read only, NOT corrected)")
for i in range(2):
    try:
        f, m = L.read_fgt_clock_unverified()
        print(f"  FortiGate   {f - m:+8.2f} s  (HTTPS Date header, 1 s resolution; {L.FGT_CLOCK_LABEL})")
    except Exception as e:
        print("  FortiGate   unreadable:", e)
    for vm in L.GUESTS:
        try:
            g, m, rtt = L.read_guest(vm)
            print(f"  {vm:<11} {g - m:+8.2f} s  (guest agent date, round trip {rtt:.1f} s)")
        except Exception as e:
            print(f"  {vm:<11} unreadable: {e}")
    try:
        s, m, rtt = L.read_splunk_clock()
        print(f"  Splunk      {s - m:+8.2f} s  (docker exec date, round trip {rtt:.1f} s)")
    except Exception as e:
        print("  Splunk      unreadable:", e)
    if i == 0:
        print("  -- second reading")

print("\n== relay")
ok, text = L.relay_check()
print("  ok" if ok else "  FAIL", mask(text))
st = L.relay_status()
print("  status:", mask(json.dumps(st, sort_keys=True)))
print("  relay.log last 15 lines:")
for line in L.tail(L.RELAY_LOG, 15):
    print("   ", mask(line))

print("\n== caffeinate")
try:
    pid = int(open(L.CAFFEINATE_PID).read())
    print("  pid file", pid, "->", sh(["ps", "-p", str(pid), "-o", "pid=,lstart=,command="]) or "NOT RUNNING")
except Exception as e:
    print("  no pid file:", e)
print("  assertions:", sh(["pmset", "-g", "assertions"]).count("caffeinate"), "lines mention caffeinate")

print("\n== Splunk container")
print("  ", sh(["docker", "inspect", "-f",
               "status={{.State.Status}} health={{.State.Health.Status}} started={{.State.StartedAt}} "
               "restarts={{.RestartCount}} oom={{.State.OOMKilled}} exit={{.State.ExitCode}} id={{printf \"%.12s\" .Id}}",
               L.SPLUNK_CONTAINER]))
print("  health log (last 3):")
print("   ", sh(["docker", "inspect", "-f",
               "{{range .State.Health.Log}}{{.Start}} exit={{.ExitCode}}\n{{end}}", L.SPLUNK_CONTAINER]).splitlines()[-3:])
print("  processes:")
print(sh(["docker", "exec", L.SPLUNK_CONTAINER, "ps", "-eo", "pid,etimes,lstart,args", "--sort=pid"]))
print("  VM file table (file-nr: allocated, unused, max):",
      sh(["docker", "exec", L.SPLUNK_CONTAINER, "cat", "/proc/sys/fs/file-nr"]))
fdcmd = ("for p in $(pgrep -f 'splunkd'); do n=$(ls /proc/$p/fd 2>/dev/null | wc -l); "
         "echo \"pid $p fds $n: $(tr '\\0' ' ' < /proc/$p/cmdline | cut -c1-90)\"; done")
print("  open files per splunkd process:")
print(sh(["docker", "exec", "-u", "root", L.SPLUNK_CONTAINER, "bash", "-c", fdcmd]))
