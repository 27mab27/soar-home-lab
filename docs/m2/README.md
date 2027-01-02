# M2: telemetry and two detections

The firewall's and the victim's logs flow into Splunk, each by a path whose limits are known. Two
detections follow: SSH brute force, and a lab host talking to a known-bad address. Then three monitors
watch the lab itself: clocks, silent sources and firewall configuration changes. Built in sessions of
about an hour, one pull request per session.

| Document | What it holds |
|---|---|
| [../../splunk/detections/ssh_bruteforce.md](../../splunk/detections/ssh_bruteforce.md) | The SSH brute-force detection as a reference: data source, logic, throttle, limits |
| [../../splunk/detections/bad_ip_contact.md](../../splunk/detections/bad_ip_contact.md) | The known-bad address contact detection, the same way |
| [decisions.md](decisions.md) | Each design decision, why, and what was ruled out |
| [acceptance.md](acceptance.md) | Every test with its real result |
| [limits.md](limits.md) | What the lab does not do, and what the logs do not say directly |
| [session-notes.md](session-notes.md) | Three lines per session: what it does, why, what breaks it (how they were written is stated at the top) |

## Sessions

1. **Log paths** (done). The victim's SSH log goes through a universal forwarder to Splunk's 9997, TLS
   with certificates on both ends, into `lab_victim`. The firewall's own logs go by UDP syslog to 5514,
   into `lab_fortigate`. Policy 2 now allows only 9997.
2. Reading the logs in Splunk: first searches. Also, the firewall's logs now reach Splunk through a
   relay on the Mac (`tools/lab-relay`): Docker Desktop broke the UDP path at every Splunk start (see
   limits).
3. **SSH brute-force detection** (done). A scheduled search (`lab_ssh_bruteforce`) fires when one
   source produces 5 or more failed SSH passwords on the victim within 5 minutes. Its username
   extraction is anchored so a forged `from … port …` in the username cannot move the source. The
   telemetry comes from `tools/lab-attack`, a tool the user runs that makes failed logins from the
   attacker to the victim only. Reference: [../../splunk/detections/ssh_bruteforce.md](../../splunk/detections/ssh_bruteforce.md).
   - **3a** built the detection and the tool (tool tests T1–T4).
   - **3b** (PR #5 follow-up) made the lab app its single definition, set its severity, and proved from
     Splunk's own alert history that one burst raises exactly one alert (alert tests D1, D4).
4. **Known-bad address detection** (done). A scheduled search (`lab_bad_ip_contact`) alerts once per
   host and address pair per hour when firewall forward traffic goes to an address on `lab_bad_ips`, an
   exact-match CSV lookup in the lab app (two documentation-range addresses). One contact is enough, and a
   blocked attempt still alerts; the alert says whether the firewall let it through (`actions`). Both
   detections now share the fields `rule_name`, `urgency`, `src`, `dest` and `event_id`. Reference:
   [../../splunk/detections/bad_ip_contact.md](../../splunk/detections/bad_ip_contact.md).
5. **Monitors, and the overnight idle test** (done). Three scheduled searches watch the lab itself, all
   selecting by index time, so a wrong source clock cannot hide lines from them. `lab_clock_skew` alerts
   when a source's median lag is over 10 s. `lab_source_silent` alerts when a host listed in
   `lab_expected_sources` (a CSV lookup in the lab app) has sent nothing for 120 s.
   `lab_firewall_config_change` alerts once per firewall configuration line, except the SOAR's own
   `soar_*` addresses. The overnight idle test (D3) raised no alert from either detection in 20.6 h. A
   lid-close sleep of the Mac set the firewall 785 s behind until its NTP fixed it, 40 min 45 s after
   the wake; the victim's drift first raised the clock alert 4 h 27 min after its reset (limits,
   "Clocks"). **Pending at the next lab start:** the persistence check, that the captured monitors
   load from the lab app and run (acceptance C2).

## Carried to M3

- **Verify the scheduler's `nobody` context.** `lab_ssh_bruteforce` is a global saved search owned by
  `nobody`, and its scheduled runs show `user=nobody` in `scheduler.log` (session 3b). Not verified:
  which roles and capabilities that context has, and which indexes it can read. Check both before the
  SOAR acts on these alerts in M3 (limits.md, "The alert is not pinned to a least-privilege account").

## Log paths (since session 2)

```
m1-victim (10.77.20.10)                                   Mac (192.168.64.1)
  sshd -> journal -> universal forwarder ----policy 2, NAT---> 9997/tcp  TLS 1.2, client certificate
                     (victim.lab.internal)                      victim.lab.internal only -> lab_victim
FortiGate (port1, 192.168.64.4)
  its own logs, syslog mode udp, format default ------------> 5514/udp  lab-relay, a process on the Mac:
                                                                 only from 192.168.64.4, one line each
                                                              -> 127.0.0.1:5515/tcp -> lab_fortigate
                                                                 (host fixed: fgt.lab.internal)
```

In session 1 Docker published 5514/udp itself. Its UDP forwarding lost the Mac's socket at the first
restart after the FortiGate switched to UDP, and at every restart after that (limits).


## Changes to running the lab (M1 runbook)

- The forwarder starts on its own when the victim boots (`SplunkForwarder.service`). After a Splunk
  restart it waits about 90 s, then reconnects by itself; the journal remembers its place, so no line
  is lost.
- `lab-session splunk-start` also needs the lab root (`~/VMs/lab-ca/root/root.crt`), which Splunk
  uses to check the forwarder's certificate.
- Do not switch branches in the repo while Splunk runs (see decisions).
- `lab-session start` starts the relay after the VMs and before Splunk; `stop` stops it first.
  `relay-start` and `relay-stop` run it alone. A Splunk restart leaves it running: it holds the
  firewall's lines until Splunk takes them.
- `lab-session check` now also fails if the relay is not running, or if the Mac has no UDP socket on
  192.168.64.1:5514 that belongs to it. It asks netstat, not `docker port`.
- If Splunk has stopped while the relay holds lines (check's relay row says "waiting for Splunk"),
  restart Splunk alone (`lab-session splunk-stop`, then `splunk-start`). Do not run `stop` first:
  it stops the relay, and the lines in its memory are lost.
- splunkd stops by itself after about 81 hours of uptime (limits). `lab-session stop` at the end of
  each day keeps it far below that.
- Closing the Mac's lid sleeps it even with `caffeinate` running, and every VM freezes. After the wake
  the Linux guests' clocks are reset, but the FortiGate stays behind until its NTP steps it (40 min 45 s
  after the wake on 2026-12-30). `lab-session recover` reboots it only if it is still more than 3 s off
  when it runs (limits, "Clocks").
- The raw evidence folder (`~/VMs/m2-evidence`) is add-only. Its files are sealed (`chflags uchg`: no
  change, rename or delete) and the folder is append-only (`chflags uappnd`): new files can be added,
  nothing can be removed. Seal each new file once it is complete (`chflags uchg <file>`). A correction
  is a new file, not an edit. Its `__pycache__` is sealed too, so Python writes no bytecode there; run
  the scripts with `python3 -B` anyway. In the repo, CI fails a change that modifies or deletes a file
  under `evidence/` (README indexes excepted), and writes no bytecode.

Related folders:
- [splunk/](../../splunk/): the compose file, the lab app, and the victim's forwarder app.
- [fortigate/](../../fortigate/): the configuration as applied, including M2's.
- [tools/lab-ca/](../../tools/lab-ca/): client certificates (`issue --client`, `--csr`).
- [tools/lab-relay/](../../tools/lab-relay/): the firewall log relay (session 2).
- [tools/lab-attack/](../../tools/lab-attack/): the attack telemetry tool (session 3).
- [evidence/M2/](../../evidence/M2/): redacted transcripts.
