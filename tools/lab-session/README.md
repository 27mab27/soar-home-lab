# lab-session

Starts, checks and stops the M1 network lab, and keeps its clocks honest.

```
tools/lab-session/lab-session start         # M0 lab stopped? keep the Mac awake, boot the 3 VMs, set the guests' clocks, start the relay, start Splunk, check
tools/lab-session/lab-session check         # compare every clock with the Mac; correct a guest 1-30 s off; check the relay; exit 1 if a clock is off by > 3 s or the relay is not right
tools/lab-session/lab-session recover       # fix a clock that check reported: restart the FortiGate, set the guests
tools/lab-session/lab-session stop          # stop the relay, then Splunk, shut the FortiGate down, then the guests; let the Mac sleep
tools/lab-session/lab-session splunk-start  # Splunk alone (VMs must be running)
tools/lab-session/lab-session splunk-stop   # Splunk alone, clean stop (container and volumes stay)
tools/lab-session/lab-session relay-start   # the firewall log relay alone (VMs must be running)
tools/lab-session/lab-session relay-stop    # the relay alone; it hands its queue to Splunk first (up to 10 s)
```

The relay and Splunk come after the VMs and go before them. Both need 192.168.64.1, the Mac's address
on UTM's Shared Network, which exists only while such a VM runs: the relay listens there for the
FortiGate's syslog (5514/udp, [tools/lab-relay](../lab-relay/)), and Splunk publishes the victim's
forwarder port 9997 there. `relay-start` and `splunk-start` refuse, with that reason, when the address
is missing. Splunk's admin password is generated into the login Keychain (item `soar-lab-splunk-admin`)
on the very first start and handed to `docker compose` in its environment only. See `splunk/README.md`.

`check` passes the relay only if it runs, the Mac has a UDP socket on 192.168.64.1:5514 and that socket
is the relay's (netstat, then lsof), its status file is fresh, and its queue is not stuck waiting for
Splunk (it gets 15 s to empty, for a check right after a Splunk start). It does not trust `docker port`:
Docker Desktop can list a UDP forward that has no socket (docs/m2/limits.md). A Splunk restart on its
own (`splunk-stop`, `splunk-start`) leaves the relay running; it queues the firewall's lines meanwhile.

## Why it exists

When the Mac sleeps, the FortiGate VM's clock stops and stays behind after the Mac wakes: 9 h 29 min
on 7 Dec, 10 h 15 min on 8 Dec. Its NTP status still said `synchronized: yes`, offset 0.017 s. A status
field says the mechanism ran, not that the result is right. M2's detections count events inside time
windows, so a wrong clock breaks them.

The design, from the M1 review:

1. **Prevent.** VMs are shut down at the end of each session; `start` keeps the Mac awake (`caffeinate`).
2. **Check.** The Mac is the reference clock. `check` fails, and names the machine, when any clock is
   more than 3 seconds off. The two Debian guests have no time source and drift (m1-victim: about
   +0.8 s per hour, measured in step 6), so `start` sets both from the Mac, and `check` corrects a
   guest that is 1 to 30 s off and prints the old offset (`CORRECTED, was +4.7 s`). A guest more than
   30 s off is not corrected: `check` fails, because that much means something else went wrong (a
   resumed VM, for example).
3. **Recover.** The rule: **if `check` fails mid-session, run `stop`, then `start`.** A fresh boot
   reads the right time from the virtual RTC before NTP runs (test K3), whatever caused the drift.
   `recover` does the same for the FortiGate alone (shut down, start, check) and sets a guest's
   clock through the guest agent. One exception: if check's relay row says "waiting for Splunk",
   restart Splunk alone first (`splunk-stop`, `splunk-start`) and wait for the relay's queue to
   empty. `stop` stops the relay before Splunk, and the lines in its memory would be lost.
4. **Monitor.** In M2, Splunk alerts on the gap between an event's time and its arrival time.

### Why not the NTP toggle

Toggling `ntpsync` (disable, then enable) was the first recovery method. It is not used any more.
Measured: 20 s to correct a 10 h offset, but about 7 min for a 2 min offset (test K2b: a 2-minute
pause of the FortiGate VM). We could not tell whether the toggle or NTP's own schedule fixed the
second one. A wait of unknown length is not a runbook step.

## How each clock is read

| Machine | Read from | Credential |
|---|---|---|
| Mac | `time.time()` | none, it is the reference |
| FortiGate | `Date` header of `https://<fgt.lab.internal>/login` (whole seconds); the address comes from `tools/lab-hosts` | none |
| attacker, victim | `date -u` through the QEMU guest agent (UTM `execute`) | none |
| Splunk | `date -u` inside the container (`docker exec`): the clock of Docker Desktop's Linux VM | none |

**The FortiGate read is a labelled exception: "identity not verified, no secret sent".** On its
evaluation licence the FortiGate has no stable HTTPS identity (new key and new internal CA about
30 s after every boot), so this read does not verify who answers. It is acceptable only because
nothing secret is sent: `read_fgt_clock_unverified()` takes no arguments and sends one
`HEAD /login` with no credentials, cookies or extra headers. An impostor could only lie about the
time. Anything that sends a secret uses `tools/labtls.py`, which fails closed and never falls back
to this read; `tools/tests/test_secret_path.py` proves both.

**"It answered" is not "it is ready".** After starting the FortiGate, `start` and `recover` also
wait until its HTTPS certificate is the one made for this boot (valid-from after the VM start), or
60 s after the start, before calling it ready. A key read earlier is the previous boot's key.

## Console fallbacks

The tool holds no FortiGate credential. (A temporary SSH-key admin, `lab-ops`, existed for the
step 3e tests only; it was deleted at test K5.) When the FortiGate must shut down, the tool
prints the console command.

Shutdown, on the FortiGate console: `execute shutdown`, then answer `y`. `stop` and `recover`
wait for the VM to power off, then carry on by themselves.

Guests need no console: `recover` sets their time through the guest agent.

## The M0 lab (Wazuh, Shuffle, tenzir) while M1 runs

Set on 2026-12-17 (step 6 closing), so that the M0 lab cannot start by itself and Docker leaves
memory for the VMs:

| What | M1 setting | Before |
|---|---|---|
| Docker Desktop memory | 4096 MiB | 10240 MiB before M1 (6144 MiB during M1 steps 0-6) |
| `single-node-wazuh.{indexer,manager,dashboard}-1`, `tenzir-node` | restart policy `no` | `always` |
| 8 Shuffle swarm services (`shuffle-workers` and the 7 app services) | removed (M2 session 2, 2026-12-23); 0 replicas from 2026-12-17 | 1 replica each |
| `shuffle-{frontend,backend,orborus,opensearch}` | stopped, `unless-stopped` (unchanged) | same |

Why the 8 services were removed: at 0 replicas, Docker's swarm ingress still published TCP
33333-33340 on every interface of the Mac, the lab network included. Their full definitions
(`docker service inspect`) were saved first, outside the repo, in `~/VMs/m0-shuffle-services/`:
one file per service, plus `services-inspect.json` with all 8. The overlay network
`shuffle_swarm_executions` and the swarm itself were kept.

Backups of Docker's settings, in `~/Library/Group Containers/group.com.docker/`:
`settings-store.json.bak-before-m1` (10240 MiB) and `settings-store.json.bak-before-4g` (6144 MiB).
They differ from the current file only in `MemoryMiB`.

**To run the M0 lab again, raise Docker's memory first.** It does not fit in 4 GB: its containers used
5.7-6.5 GiB when measured on 5-6 Dec. Stop M1 first
(`lab-session stop`), then:

```
# 1. Docker memory back to 10 GB (or: Docker Desktop > Settings > Resources > Memory)
docker desktop stop
python3 -c 'import json,os; p=os.path.expanduser("~/Library/Group Containers/group.com.docker/settings-store.json"); s=json.load(open(p)); s["MemoryMiB"]=10240; json.dump(s,open(p,"w"),indent=2)'
docker desktop start
docker info --format '{{.MemTotal}}'      # about 9.7 GiB (4096 MiB shows as 4106346496)

# 2. restart policies back (only if they should start with Docker again)
docker update --restart=always single-node-wazuh.indexer-1 single-node-wazuh.manager-1 single-node-wazuh.dashboard-1 tenzir-node

# 3. start the containers
docker start single-node-wazuh.indexer-1 single-node-wazuh.manager-1 single-node-wazuh.dashboard-1 tenzir-node
docker start shuffle-opensearch shuffle-backend shuffle-frontend shuffle-orborus

# 4. re-create the 8 Shuffle swarm services from the saved definitions, 1 replica each.
#    Each spec goes to the Docker Engine API (POST /services/create) unchanged, except: replicas 1,
#    and the network given by name, because a re-created network gets a new ID.
cd ~/VMs/m0-shuffle-services
for s in shuffle-workers email_1-3-0 http_1-4-0 shuffle-ai_1-1-0 shuffle-subflow_1-1-0 \
         shuffle-tools_1-2-0 shufflehealthcheck_1-1-0 virustotal_v3_1-1-0; do
  python3 -c 'import json,sys; s=json.load(open(sys.argv[1]))[0]["Spec"]; s["Mode"]["Replicated"]["Replicas"]=1
[n.update(Target="shuffle_swarm_executions") for n in s["TaskTemplate"].get("Networks",[])]; print(json.dumps(s))' "$s.json" |
  curl -s --unix-socket ~/.docker/run/docker.sock -H 'Content-Type: application/json' \
    --data-binary @- http://localhost/services/create; echo
done
docker service ls        # the 8 services, 1/1 each once their images start
```

Tested on 2026-12-23 with one saved spec, renamed, without its port and at 0 replicas: Docker accepted
it and resolved the network name to the existing network; the test service was then removed. The full
restore (all 8, ports published, 1 replica) has not been run.

Back to M1 afterwards: `docker stop` those containers (never `down -v`), restart policy `no`,
Docker memory to 4096 MiB. Remove the 8 services again (`docker service rm` with the names above),
because at 0 replicas they still publish 33333-33340 on every interface. `lab-session start` refuses to
run while M0 containers run.

## Limits

- The guests have no time source: m1-victim gains about 0.8 s per hour (+2.8 s at 22:03 UTC, +4.7 s
  at 00:20 UTC on 16-17 Dec). `start` and `check` correct this (see Check above). A future fix would be
  an NTP source for the guests.
- The FortiGate reading has 1-second resolution, and each guest reading carries a guest-agent round
  trip of under a second. Both are small against the 3-second tolerance.
- The FortiGate needs the hotspot (internet) at boot to validate its licence and to reach NTP.
- The FortiGate's memory log is lost at shutdown. Copy any log evidence before `stop`, and before
  `recover` when it restarts the FortiGate.
- `execute time HH:MM:SS` as a restricted admin (`lab-ops`, with `ntpsync` disabled) returned no
  error and did not change the clock. Cause unknown. Only reading the clock afterwards showed it.
