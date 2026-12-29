# M2 decisions

Each row gives the decision and the reason. The last column names an alternative only where one was
actually tried or ruled out during M2. Test IDs refer to [acceptance.md](acceptance.md).

## Session 1: log paths

| Decision | Why | Instead of |
|---|---|---|
| The victim's logs reach Splunk through a universal forwarder on 9997, with certificates on both ends | Plain syslog cannot prove who sent a line (M1 test S4). Each sender gets its own certificate: identity, revocation and containment per machine (O1) | Syslog from the victim on 5514, as in M1 |
| Splunk accepts on 9997 only a client certificate that chains to the lab root and names `victim.lab.internal` | A certificate from the lab root alone is not enough: the name is checked separately (O1c) | — |
| The victim generated its own key; the Mac only signed its request (`lab-ca issue --client --csr`) | The key has never left the machine it belongs to. It exists only in `victim.pem` on the victim, mode 400, user `splunkfwd` | A key made on the Mac and copied over, as for the M1 server certificates |
| Client certificates are clientAuth only, with the name and no IP | A client certificate cannot run a server, and a server certificate is refused as a client (O1b). The victim reaches Splunk through NAT, so an address would prove nothing | — |
| The client CA is `server.conf [sslConfig] sslRootCAPath` = the lab root, splunkd-wide | Splunk 10.0 has no per-port CA setting for the forwarder input; the per-input `rootCA` is deprecated. Recorded as a limit | The deprecated `inputs.conf [SSL] rootCA` |
| The forwarder package reached the victim through the guest agent, with its SHA-512 checked against Splunk's published value on the Mac and again on the victim | The victim never gets a network path to the internet | A download on the victim |
| The forwarder's configuration is a repo app, owned by root on the victim; no management port; no admin user | The forwarder cannot change its own configuration, opens no listening port, and has no login | — |
| The SSH log is read from the systemd journal (`journald` input, unit `ssh.service`) | Debian 13 has no rsyslog and no `/var/log/auth.log`. Failed logins stay in `ssh.service` (L1a) | — |
| Port 5514 carries the firewall's own logs only, into its own index `lab_fortigate`, with `host` fixed to `fgt.lab.internal` | Origin over syslog cannot be proven, so one port has one intended sender, and the gap is recorded | — |
| The firewall's logs travel over UDP (reviewer, reversing M1's TCP choice) | FortiGate's TCP ("reliable") mode frames messages by a length prefix with nothing between them. Splunk cannot split that reliably: a message that ends in a digit loses it to the next length. Over a network inside one Mac, possible loss (measured: 0 of 200, L1d) beats certain corruption. A heartbeat alert follows in session 5 | TCP 5514, with an octet-count line breaker and a frame check (built, tested offline only, then removed) |
| Each UDP datagram is kept exactly as sent: no header added by Splunk, `<PRI>` kept | One datagram, one event, with the firewall's own date and time read as UTC | — |
| Raw evidence stays in `~/VMs/m2-evidence`; curated copies go to `evidence/M2/`. One pull request per session | Same rules as M1. Work never sits uncommitted for weeks | — |
| Never switch branches in the repo while Splunk runs | Splunk's configuration is bind-mounted from the working tree. Switching to an old branch removed `splunk/` and left the running container on deleted files (fixed by a restart, no data lost) | — |

## Session 2: the firewall log relay

| Decision | Why | Instead of |
|---|---|---|
| The firewall's syslog reaches Splunk through a relay, a process on the Mac (`tools/lab-relay`, reviewer decision). It owns 192.168.64.1:5514/udp and passes each datagram as one line to a Splunk TCP input published on 127.0.0.1:5515 only. Docker no longer publishes 5514/udp | Docker Desktop's UDP forwarding lost the Mac's socket at every Splunk start (limits). The relay takes Docker's UDP forwarding out of the path, keeps receiving while Splunk restarts, and sees the real sender. Production does the same: devices send syslog to a collector, not straight to the SIEM | Pausing the FortiGate's syslog around every Splunk start (two console edits per start). A relay container started after Splunk is healthy (still Docker's UDP forwarding). A Docker Desktop UDP setting (not checked; would change Docker for the whole Mac) |
| The relay accepts datagrams only from the FortiGate's address (`tools/lab-hosts`), and drops and counts the rest | Docker hid every sender's address (192.168.65.1), so Splunk could not filter. An address check is not proof of origin (limits), but it is better than none | — |
| A line leaves the relay's queue only once Splunk's input has read it: one TCP connection per batch; wait 0.3 s for the connection to stay open, send, half-close, and count the batch only when Splunk closes its side. A failure after sending sends the batch again (at-least-once) | Measured on Docker Desktop: a published TCP port accepts a connection even while nothing listens in the container, then closes it within 2 ms, so a write looks successful and is lost. Docker closes the Mac side only after the container has read up to the FIN (1.0 s with a container that waited 1 s, for 100 B to 8 MB), so that close confirms the read | One long-lived connection: a write into a connection that Docker accepted while Splunk was down is lost without an error |
| The relay is started and stopped by `lab-session`, and `check` looks for its socket with netstat | `docker port` kept listing the dead UDP forward. Only the Mac's socket table showed the fault | — |

## Session 3: the SSH brute-force detection and its attack tool

| Decision | Why | Instead of |
|---|---|---|
| `tools/lab-attack` makes the attack telemetry. The user runs it on the Mac; it drives failed SSH logins from the attacker through UTM's guest agent, with the target hardcoded to the victim (10.77.20.10) and no option to change it. It runs `lab-session check` first and changes nothing on Splunk, the firewall or the victim | A detection is only as trustworthy as the telemetry it is tested on. A repeatable, scoped tool makes that telemetry without hand-typing SSH each time, and the hardcoded target keeps it from ever pointing elsewhere | Typing `ssh` by hand per attempt (no record of source ports or timing); a tool that takes a target (could be aimed at anything) |
| The wrong password is fed to OpenSSH through `SSH_ASKPASS` (`SSH_ASKPASS_REQUIRE=force`), and the username is passed with `ssh -l` | Only a real password attempt produces a `Failed password` line; a key-only or `BatchMode` attempt sends no password and never logs one (M2 session 1, L1a). `-l` passes the username as one argument, so spaces and punctuation reach sshd unchanged — no special client is needed (test T3) | `BatchMode=yes` (no `Failed password` line); assuming the stock client cannot send a username with spaces (it can) |
| The detection's rex is anchored to the end of the line (`ssh2\s*$`) with a greedy username capture, so `src`/`src_port` come from the ` from <ip> port <n> ssh2` that sshd writes last | The username is attacker-chosen text that sshd logs verbatim before its own trailing fields. A pattern that reads the first ` from … port …` can be moved to a forged address inside the username (log injection). Anchoring to the end takes sshd's real suffix (test T3) | Matching the first ` from … port …` on the line (the attacker forges an earlier one and `src` becomes their choice) |
| `event_id = md5(src . "|" . first_seen)` groups a burst into one alert, and `alert.suppress` by `src` for 10 minutes | One guessing burst should raise one alert, not one per minute of the schedule. A stable id per (source, first failure) reconciles the repeats | Alerting on every scheduled run that still sees the burst in its window |

## Session 3b: the detection's throttle, severity and single definition

| Decision | Why | Instead of |
|---|---|---|
| Keep exactly one definition of `lab_ssh_bruteforce` — the lab app's — and delete the copy that building it in Splunk Web left in `etc/apps/search/local` | A search that exists in two places schedules twice and fires (or suppresses) twice; the repo must be the one source of the detection. The Web copy was global/scheduled too, so both ran | Leaving the Web copy in place (two scheduled instances after any restart) |
| Set `alert.severity = 3` (warn / Medium) explicitly in the conf, not left to the default | A detection's severity is part of its definition and should be stated, not inherited from whatever Splunk's default happens to be. Failed passwords are attempts, not a confirmed compromise, so warn — and 3 was also the value the alert first ran with | Relying on the implicit default (invisible in the repo; could change between versions) |
| Validate "one burst → one alert" from Splunk's own alert history (Triggered Alerts REST, `_audit action=alert_fired`, `scheduler.log`), with three bursts >12 minutes apart ending at different seconds of the minute | The claim is about the scheduler and the 10-minute `src` suppression, not about the SPL run by hand. Only Splunk's record of what actually fired proves it; spacing beyond the suppression window isolates each burst, and varied end-seconds show the latency is just the wait to the next minute | Re-running the SPL by hand (shows the count, not what the scheduler did); bursts inside the 10-minute window (would be suppressed, not independent) |
