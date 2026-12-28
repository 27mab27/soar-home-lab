"""M2 session 2: switch the firewall path to the relay. Starts the relay (it queues while Splunk has no TCP input),
stops Splunk, copies the prepared lab app files (inputs, props, app) into the repo, starts Splunk (compose
recreates the container: 5514/udp no longer published, 5515/tcp on 127.0.0.1), waits for the relay's queue
to empty, shows the result, runs check.   usage: s2-switch-script.py REPO PREPARED_DIR"""
import os, shutil, subprocess, sys, time, datetime
repo, prepared = sys.argv[1], sys.argv[2]
sys.path.insert(0, repo + "/tools/lab-session"); sys.path.insert(0, repo + "/tools"); sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lab_session as L, s1lib as S, s2lib as R  # noqa: E402
print(f"== switch at {datetime.datetime.now(datetime.timezone.utc):%Y-%m-%dT%H:%M:%SZ}")
print("before: Mac UDP 5514 socket:", L.mac_udp_bound(L.LAB_NET_IP, 5514))
if L.relay_start() != 0:
    sys.exit("relay did not start")
time.sleep(3)
print("relay right after start:", R.relay_status()["state"], R.relay_status()["counters"])
if L.splunk_stop() != 0:
    sys.exit("Splunk did not stop cleanly; files not copied")
for f in ("inputs.conf", "props.conf", "app.conf"):
    shutil.copyfile(os.path.join(prepared, f), os.path.join(repo, "splunk/apps/lab_m1/default", f))
    print("copied", f)
rc = L.splunk_start()
print("splunk-start exit", rc)
st = R.wait_relay_drained(240)
print("relay after Splunk start:", st["state"], "queue", st["queue_lines"], st["counters"])
print("== docker port"); print(subprocess.run(["docker", "port", "m1-splunk"], capture_output=True, text=True).stdout.strip())
print("== Mac: UDP 5514 socket", L.mac_udp_bound(L.LAB_NET_IP, 5514), "holders", L.udp_socket_pids(L.LAB_NET_IP, 5514),
      "relay pid", L.relay_pid())
print("== Mac: TCP listeners 5515/9997")
print(subprocess.run("lsof -nP -iTCP:5515 -iTCP:9997 -sTCP:LISTEN | awk 'NR>1{print $1,$9}'", shell=True, capture_output=True, text=True).stdout.strip())
print("== inside the container (btool)")
r = subprocess.run(["docker", "exec", "-u", "splunk", "m1-splunk", "bash", "-c",
                    "/opt/splunk/bin/splunk btool inputs list tcp://5515 --debug | grep -vE '_rcvbuf|queue|evt_|interval|python|log_on_completion' "
                    "| sed 's#/opt/splunk/etc/##'; echo \"udp://5514 stanzas: $(/opt/splunk/bin/splunk btool inputs list udp://5514 | wc -l)\"; "
                    "/opt/splunk/bin/splunk btool app list lab_m1 | grep -E '^version'"], capture_output=True, text=True)
print(r.stdout.strip())
print("== check"); print("check exit", L.check())
