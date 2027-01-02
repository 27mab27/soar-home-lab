# M2 acceptance table

Every M2 test, with its result as it actually happened. Evidence paths are relative to
[evidence/M2/](../../evidence/M2/). Every test script runs `lab-session check` first and refuses to
run if it fails.

**Status key**

| Status | Meaning |
|---|---|
| PASS | Passed as designed. |
| PASS (revised) | Passed after the reviewer changed the test, with the reason given. |
| FAIL, accepted | Failed. The reviewer accepted the result as a recorded limit. |
| BLOCKED | Could not be done. The cause is given. |
| REPLACED | Dropped, and another test was run instead. |
| PENDING | Not run yet. |

## Session 1: log paths

Before the tests, the user changed policy 2 from TCP 5514 to TCP 9997 and predicted the result. From
the victim, before the change: 5514 connected, 9997 timed out. After it (nothing listening on 9997
yet): 5514 timed out (the firewall drops it), 9997 was refused at once (the Mac answered). Evidence:
session1-log-paths/s1-victim-ports-before-*, s1-victim-ports-after-*.

| Test | Passes when | Status | Evidence |
|---|---|---|---|
| O1 | From the Mac, a connection to 9997 without the victim's certificate is refused, and nothing reaches `lab_victim` | PASS. The forwarder was stopped during the test; `lab_victim` stayed at 8 events and the marker sent after each handshake was found nowhere. O1a, no client certificate: refused in the handshake ("peer did not return a certificate"). O1a', plain TCP: closed ("wrong version number"). O1b, the splunk.lab.internal certificate: refused in the handshake for its purpose ("unsuitable certificate purpose": it is a server certificate), not for its name. | session1-log-paths/s1-o1-20261223T174630Z.txt |
| O1c (extra, beyond the brief) | A valid lab client certificate under another name is refused | PASS. `o1-other.lab.internal` (lab root, clientAuth) completed the TLS handshake. Splunk then refused its name ("did not match any allowed names (victim.lab.internal)") and closed the connection. Signature and name are separate checks. | same; s1-o1-other-cert-* |
| L1a | One failed SSH login on the victim is searchable in `lab_victim`; the delay is recorded | PASS. A wrong password for a user that does not exist, from the attacker. Searchable 1.0 s after the attempt ended. All three sshd-session lines (Invalid user, Failed password, Connection closed) and the two pam_unix lines arrived. | s1-l1a-*, s1-l1a-followup-* |
| L1b | One SSH attempt attacker → victim: the firewall's lines for it are in `lab_fortigate` with srcip, dstip, dstport, action, policyid and sessionid extracted; the delay is recorded | PASS. Two lines for one connection, same sessionid: `action=start`, then `action=close` with duration and packet counts, policy 1. There is no `accept` line for allowed traffic. The first line was searchable 0.6 s after the attempt ended; each line was indexed within 1 s of its own timestamp. | s1-l1b-20261223T182310Z.txt |
| L1c | One denied attempt (attacker → victim port 80) gives a deny line with policyid 0 | PASS. One line, `action=deny`, policyid 0, searchable 0.4 s after the attempt. | s1-l1c-20261223T182430Z.txt |
| L1d | Loss over UDP: 200 denied connections to 200 different ports, counted as distinct destination ports in Splunk | PASS: 0 of 200 lost. 256 lines in all: 56 ports had two deny lines each (see limits). | s1-l1d-*, s1-l1d-followup-* |
| L1e | Attribution: a test address created and deleted with the API token appears in the event log under `soar-api` | PASS. Two event lines (logid 0100044547), `user=soar-api`, `ui=https(192.168.64.1)`, `action=Add` and `action=Delete`, `cfgobj=soar_m2_test`. The firewall stamped the Delete before the Add (see limits). | s1-l1e-*, s1-l1e-followup-* |

## Session 2: the firewall log relay

The switch, 2026-12-23 20:46:44 UTC, in this order: relay started, Splunk stopped, the three lab app
files copied, Splunk started (compose re-created the container). While Splunk was down the relay
queued 30 firewall lines (4 connections refused, then 11 accepted and closed by Docker before
Splunk's input listened) and forwarded all 30 once it opened; all 30 are in `lab_fortigate`. After it:
`docker port` lists 5515/tcp on 127.0.0.1 and no 5514/udp. netstat and lsof show that the relay owns
UDP 192.168.64.1:5514. btool shows `[tcp://5515]` and no `udp://5514` stanza. The app is at version
2.1.0, and `lab-session check` passes with the relay row. The forwarder reconnected by itself (cookedSSL).
Evidence: session2-relay/s2-switch.txt.

Ground truth for R2-R4: a packet capture (tcpdump on bridge100) of every datagram from 192.168.64.4 to
192.168.64.1:5514. Each one is matched to Splunk events by the firewall's `eventtime` field (in
nanoseconds; every captured datagram had one, and none repeated). The captures stay outside the repo
because they contain the firewall's serial; only the counts are here.

| Test | Passes when | Status | Evidence |
|---|---|---|---|
| R1 | A datagram from the Mac's own address is dropped and counted, and never reaches Splunk | PASS. One datagram from 192.168.64.1 with a marker. Relay counters: `received` +1, `dropped_source` +1, nothing else; dropped from 192.168.64.1: 0 → 1; one log line ("not an allowed sender (counted, not logged again)"). The marker was in no index 35 s later. | session2-relay/s2-r1.txt |
| R2 | Firewall logs arrive: every datagram the firewall sent during the test is in `lab_fortigate`, once | PASS. 10 denied SYNs from the attacker (ports 32000-32009), with the capture running from before them until about 95 s after. 18 datagrams captured, 18 in Splunk, 0 missing, 0 duplicates. All 10 ports, 14 deny lines. Each event has source `tcp:5515`, sourcetype `lab:fortigate` and host `fgt.lab.internal`, with action, policyid, srcip, dstip and dstport extracted. Indexed 1.0 s after the event's own timestamp. | session2-relay/s2-r2.txt |
| R3 | Splunk is restarted while the firewall sends: the path recovers and no line is lost | PASS. 300 denied SYNs, one every 0.5 s (150.9 s). Splunk was stopped 15 s in and was healthy again 87 s later. 376 datagrams captured, 376 in Splunk, 0 missing, 0 duplicates. All 300 ports have a line (356 lines). The relay queued up to 154 lines, counted 14 `not_ready` (Docker accepted, then closed, while Splunk's input was down) and forwarded all 376, with `unconfirmed` 0 and `send_failures` 0. The forwarder reconnected by itself. | session2-relay/s2-r3.txt |
| R4 | L1d again, through the relay: 200 denied connections to 200 ports, nothing lost | PASS: 0 of 200 lost. 200 SYNs in 2.2 s. 260 datagrams captured, 260 in Splunk, 0 missing, 0 duplicates. 200 of 200 ports, 257 lines. | session2-relay/s2-r4.txt |

Side task (the user approved it): the 8 old Shuffle swarm services were removed after their definitions
were saved outside the repo (tools/lab-session/README.md). Before: a TCP connection to each of
33333-33340 succeeded on loopback, on bridge100 (192.168.64.1) and on en0 (IPv4 and IPv6). After: every
one was refused, and lsof and netstat show no listener. awdl0 and utun0-5 timed out both before and
after. Evidence: session2-relay/s2-shuffle-ports-before.txt, s2-shuffle-ports-after.txt.

After the tests: splunkd stopped by itself, and the relay held the firewall's lines. The lab ran without
a restart from 2026-12-23 20:53 UTC. At 2026-12-27 06:08:39 splunkd stopped, because the Docker VM
had run out of open files (limits: Splunk's resource-usage helper). Found on 2026-12-28 at 16:12 UTC:
the container was marked unhealthy with no splunkd in it, `check` failed on the relay ("waiting for
Splunk") and on m1-victim's clock (+118.9 s, more than check corrects), and the relay held 5,735 lines
(cap 10,000). Recovery, with the user's approval: Splunk was restarted alone and the relay kept running
(Splunk was down 85 s for the restart). The relay handed over all 5,735 lines in 6 batches, and its queue was empty at
16:19:24. Checked in Splunk:

- the window from the relay's last delivery before the crash (06:08:33) to the restart: 5,735 events,
  the size of the queue, indexed at 16:19, up to 34.2 h after they were sent;
- every line since the relay started (2026-12-23 20:46:44): 21,810 events, equal to the relay's
  `forwarded_lines` (21,810), read twice 20 s apart with the same result. Every event has an
  `eventtime` and none repeats. Source `tcp:5515`, host `fgt.lab.internal`;
- no empty hour among the 115 full hours since the relay started (139-277 events an hour).

There was no packet capture over the 34 h, so this is the relay's count against Splunk's, not the
firewall's. `send_failures` and `unconfirmed` stayed 0. The victim had no SSH activity in the window
(0 events in `lab_victim`). Its forwarder reconnected by itself (cookedSSL, 16:22:29). `lab-session
recover` set m1-victim's clock (it was +119.4 s off), and `check` passed at 16:23:03 on every row. The
restart also showed that `splunk-stop` had judged a stop by an old splunkd.log line: it found
"Shutdown complete" although splunkd had died a day and a half earlier. It now reads the log as the
splunk user (splunk/README.md). Evidence: session2-relay/s2-recover.txt, s2-recover-clock.txt,
s2-fd-leak.txt.

## Session 3: SSH brute-force detection

The attack telemetry tool `tools/lab-attack` makes real failed SSH logins from the attacker to the
victim (10.77.20.10, and nothing else), to drive the detection `lab_ssh_bruteforce`
(splunk/apps/lab_m1/default/savedsearches.conf). The tool runs `lab-session check` first and changes
nothing on Splunk, the firewall or the victim. The detection built in Splunk Web was captured into the
lab app unchanged. Evidence: session3-ssh-brute-force/. Tool tests re-run 2026-12-28; the alert tests
and the dedup/severity follow-up are session 3b (2026-12-29), evidence `session3b-*`.

### Tool tests (T1–T4): the attack tool

These check `tools/lab-attack` itself — scope and the telemetry it produces. (Renamed from D1–D4; the
D-labels now belong to the detection plan's alert tests below.)

| Test | Passes when | Status | Evidence |
|---|---|---|---|
| T1 | The tool targets only the victim | PASS. The CLI has no target option. Run directly with a forged target (192.0.2.1, TEST-NET), the driver refused — `{"error": "refusing target '192.0.2.1': this tool only targets the lab victim 10.77.20.10"}`, exit 2, no connection made. | s3-d1d2d3.txt |
| T2 | One failed login (default, non-existent user) gives one `Failed password` in `lab_victim` | PASS. User `nouser-0d6daf8d`, one attempt from source port 32774. Three sshd lines (`Invalid user`, `Failed password`, `Connection closed`); one `Failed password` event in `lab_victim`, searchable on the first search. | s3-d1d2d3.txt |
| T3 | A username that forges `from … port … ssh2` is logged verbatim, and the detection's rex still reads the real source | PASS. User `evil from 1.1.1.1 port 22 ssh2`, source port 45478. sshd logged `Failed password for invalid user evil from 1.1.1.1 port 22 ssh2 from 10.77.10.10 port 45478 ssh2`. The detection's anchored rex returned `src=10.77.10.10`, `src_port=45478`, `user=evil from 1.1.1.1 port 22 ssh2`: the forged `1.1.1.1 port 22` stayed inside `user`. | s3-d1d2d3.txt |
| T4 | A burst crosses the threshold and the detection returns one row for the source | PASS. 8 attempts (one source, one user `nouser-bca93b58`, source ports 36144-49096) over ~29 s. The detection's own SPL over the last 5 minutes returned one row: `src=10.77.10.10`, `failures=10`, `users=3`, with an `event_id`. The 10 and 3 are correct — the per-source 5-minute window also held T2 and T3 (8 + 1 + 1 failures, three usernames, all from 10.77.10.10); the burst user alone was 8. The same SPL over a 5-minute window before the burst returned 0 rows. | s3-d4.txt, s3-d4-isolation.txt |

On T4's `failures`=10: yes, it is 8 for the burst alone — the detection aggregates by source over 5
minutes, so adjacent single attempts from the same source add to it. The clean per-burst count (8, one
user) is shown by the isolated bursts in D1/D4 below, each >12 minutes from the next.

### Alert tests (D1, D4): the scheduled alert

These are the detection plan's own tests — not the tool, but what the scheduled alert does: it fires
once per burst, reconciles to a stable `event_id`, and the latency is bounded. The alert runs every
minute over a 5-minute window and suppresses by `src` for 10 minutes (savedsearches.conf). Counts are
from Splunk's own alert history (Triggered Alerts REST, cross-checked against `_audit action=alert_fired`
and `scheduler.log`). **Test definitions drafted by Claude Code from the results — for reviewer
confirmation.**

| Test | Passes when | Status | Evidence |
|---|---|---|---|
| D1 | One burst of ≥5 from a source raises exactly one triggered alert (the 10-minute per-`src` suppression stops the repeated scheduled runs that still see the burst from re-firing) | PASS. Three bursts (2026-12-29), each 8 attempts from 10.77.10.10, >12 min apart, ending at different seconds (:10, :33, :54). Splunk's own Triggered Alerts and `_audit action=alert_fired` each show **exactly one** fired alert per burst — `trigger_time` 15:41:00, 15:54:00, 16:06:00Z, distinct `event_id`s `866284…`, `c9fd41…`, `e0667f…`. `scheduler.log` over the window: **3 fired, 8 suppressed** — each burst fired once, then the following minute-runs that still saw it in the 5-minute window were suppressed by the per-`src` rule. | session3b-bursts.txt, session3b-history-bursts.txt |
| D4 | The fired alert reconciles to a stable `event_id` (`md5(src\|first_seen)`, identical in the alert and in manual SPL re-runs) and fires within about one scheduler minute of the burst | PASS. Each fired alert carried an `event_id`, stable across the burst's window (the suppressed re-runs reconcile to the same id). On 28 Dec the user confirmed it was identical in the alert and in two manual SPL runs (`7abe1487…`). Latency from the 5th failure: **3.9 s, 40.1 s, 17.3 s** — bounded by the once-a-minute schedule (fires at the first minute boundary after the 5th failure enters the window). It fires on the 5th-in-window, not at burst end, so latency from the burst end ranged **−9.5 to +26.5 s**: burst 1 fired mid-burst (`failures`=5 at fire time), bursts 2–3 with the full 8 in the window. | session3b-bursts.txt |

28 December (the user's verification, as reported by the reviewer): one alert, 7.6 s after the burst;
`event_id` `7abe1487…` identical in the alert and in two manual runs of the SPL. Splunk's retained
history confirms that fired alert — `trigger_time` 2026-12-28T19:46:00Z, `event_id`
`7abe14874d01705f3189e2353fadc6fb`, `failures`=8, `users`=1 — and a second, separate burst at
20:23:00Z that also fired exactly once (`event_id` `6a595825…`, `failures`=10).

## Session 4: known-bad address contact, and the shared alert format

The second detection, `lab_bad_ip_contact`: a firewall forward-traffic line whose destination is in
`lab_bad_ips`, a CSV lookup in the lab app (`splunk/apps/lab_m1/lookups/lab_bad_ips.csv`, definition in
`default/transforms.conf`). The user built and verified the detection in Splunk Web; it was captured into
the lab app (`default/savedsearches.conf`) and the Splunk Web copy removed. Both detections now share the
output fields `rule_name`, `urgency`, `src`, `dest` and `event_id`. The user ran the positive and negative
control attempts earlier in the session and verified them in Splunk; the alert tests A1-A3 were run from
m1-victim (`s4-alert-tests.txt`): A1 `nc -zv -w 3 203.0.113.66 443` at 16:43:25.500Z, A2 the same at
16:45:25.591Z, A3 `nc -zv -w 3 198.51.100.99 443` (not listed) at 16:45:29.720Z; each timed out (firewall
drop).

| Test | Passes when | Status | Evidence |
|---|---|---|---|
| D2 | Contact with a listed address gives one alert; a repeat within the throttle gives none; an unlisted address gives none; the alert carries the shared fields | PASS (verified by the user in Splunk). One alert 35 s after A1; no second alert for A2; no alert for A3; all five shared fields present, with the reason (`threat_note`). Splunk's history: Triggered Alerts 1 (`trigger_time` 16:44:00Z, severity 4, `event_id` `311b45e4…`), `_audit action=alert_fired` 1, `scheduler.log` **fired 1, suppressed 6** (the 16:45-16:50 runs, which still held A1 and then A2 in their window). A3's three deny lines produced no row. | s4-alert-tests.txt, s4-scheduler-bad-ip.txt |
| C1 | `lab_bad_ip_contact` has one definition, in the lab app, before and after a container recreate | PASS. Found: one copy, made in Splunk Web (`search` app, owner `admin`). Captured into the lab app with its search and every functional setting unchanged, plus one line added with the user's approval (`values(action) AS actions`); the Splunk Web copy deleted over REST. Before the recreate and after it (new container id): one definition of each detection, app `lab_m1`, global, scheduled, with the repo's throttles. The loaded search run by hand over A1-A3 gives one row, `actions=deny`, the same `event_id` as the fired alert. | s4-dedup.txt, s4-recreate.txt, s4-action-check.txt |
| SF1 | `lab_ssh_bruteforce` carries the shared fields (`rule_name`, `urgency` medium, `dest` = the host that logged the failures), its `event_id` formula unchanged; one burst gives one alert | PASS. One burst of 8 (2026-12-29 19:00:39-19:01:10Z, attacker clock): Triggered Alerts 1 (`trigger_time` 19:01:00Z, app `lab_m1`, severity 3), `_audit` 1, `scheduler.log` **fired 1, suppressed 4** (19:02-19:05). The result carries all five shared fields: `rule_name=lab_ssh_bruteforce`, `urgency=medium`, `src=10.77.10.10`, `dest=victim`, `event_id`. Recomputing `md5(src\|first_seen)` from the burst's first failure gives the alert's `event_id` exactly. As in D1, it fired mid-burst (`failures`=5). | s4-ssh-burst.txt |
| LK1 | `\| inputlookup lab_bad_ips` returns the two listed addresses, run from the Search app | PASS. 2 rows: `198.51.100.23` (simulated command-and-control address) and `203.0.113.66` (simulated malware download host), both `list_source=lab-test`. REST from the Search app's context shows the definition and the file in app `lab_m1`, sharing `global`, read `*`; no other definition or file of that name in any app; `btool` sources the definition from `lab_m1/default/transforms.conf`. | s4-lookup-check.txt |
| LK2 | The lookup matches exactly: only a listed address matches | PASS (`makeresults` only, no traffic). `198.51.100.23` and `203.0.113.66` matched. `198.51.100.2` (a prefix), `198.51.100.230` (longer), `203.0.113.6` (shorter) and ` 198.51.100.23` (leading space) did not. | s4-lookup-check.txt |

## Session 5: three monitors, and the overnight idle test

Three monitors watch the lab itself: `lab_clock_skew` (a source's clock is off), `lab_source_silent` (an
expected source stopped sending) and `lab_firewall_config_change` (the firewall's configuration changed).
The user built and verified them in Splunk Web; they were captured into the lab app
(`default/savedsearches.conf`) and the Splunk Web copies removed. The list of expected sources is a CSV
lookup in the lab app (`lookups/lab_expected_sources.csv`, `[lab_expected_sources]` in
`default/transforms.conf`). All three select events by index time, so a wrong source clock does not hide
them (limits, "The monitors"). Counts are from Splunk's own history: Triggered Alerts, `_audit
action=alert_fired` and `scheduler.log` agree in every row below. Evidence: session5-monitors/. Times are
UTC. **Test definitions drafted by Claude Code from the session's results, for reviewer confirmation;
the reviewer accepted session 5 on 2026-12-31.**

D3 is the detection plan's overnight idle test (session 3's D1 and D4, session 4's D2). It ran between
sessions 4 and 5, with no test traffic.

| Test | Passes when | Status | Evidence |
|---|---|---|---|
| D3 | A quiet lab raises no alert: overnight, with no test traffic, neither detection fires, and the lab keeps running | PASS. Window 2026-12-29T19:01:10.778Z (the end of session 4's SSH burst, attacker clock) to 2026-12-30T15:36Z, 20.6 h. **0 alerts** from either detection. Each ran 1,232 of 1,232 scheduled runs, all successful, with no missing minute. `lab_ssh_bruteforce` had 4 suppressed runs (19:02-19:05), all before its throttle from session 4 ended at 19:11, and none after. Both searches over the whole window: 0 rows, 0 failed passwords, 0 lookup matches. Firewall lines: longest gap 32 s; relay accepted 3,915 = 3,915 indexed. Victim forwarder: longest gap 31 s. Splunk health green, no restart. The Mac did not sleep. Victim clock −0.2 to +20.9 s (not corrected; limits, "Clocks"). | s5-d3-overnight-state.txt, s5-d3-overnight-splunk.txt, s5-d3-overnight-followup.txt, s5-d3-clock-offsets.txt, s5-d3-mac-capture.txt |
| CS1 | A source clock off by more than the threshold raises one alert for that host, then none for an hour | PASS. The Mac slept 788 s (16:04:36-16:17:44Z); the FortiGate came back 785 s behind. One alert at **16:35:00Z**: `host=fgt.lab.internal`, `median_lag` 785, 11 events, severity 3. The next 5 runs (16:40-17:00) still saw it and were suppressed. Threshold 5 s at the time. | s5-sleep-\*.txt, s5-skew-alert-before.txt, s5-close-capture.txt |
| CS2 | A slowly drifting clock is caught once it passes the threshold (seen, not staged) | PASS. The victim's clock gains about 1 s an hour after its reset at wake (16:17:44Z). **First alert for `victim` at 2026-12-30T20:45:01Z**, `median_lag` −5.111 s (223 events), 4 h 27 min after the reset; then 6 more, about every 65 minutes (the throttle), the last at 03:15:00Z (`median_lag` −8.119). Threshold 5 s at the time. | s5-after-recover.txt, s5-close-capture.txt |
| CS3 | Once the clocks are right, the alert returns no rows | PASS, from `scheduler.log` (the user also ran this negative test by hand in Splunk). The FortiGate's own NTP stepped its clock at **16:58:29Z, 40 min 45 s after the wake**, without a reboot; from the 17:05 run, 44 runs in a row had 0 results (to 20:40). `lab-session recover` set the victim's clock back at 04:03:16Z (+12.1 s; the FortiGate needed nothing, −0.1 s); from the 04:10 run, 0 results through the last run before the stop (05:10, 13 runs). The threshold was raised to 10 s at 04:13:50Z (Splunk's configuration tracker); it is 10 s in the captured definition. | s5-recover.txt, s5-after-recover.txt, s5-close-capture.txt, s5-webcopy-delete.txt |
| SS1 | An expected source that stops sending raises one alert for that host | PASS. On the console the user turned the firewall's syslog off at 04:24:35Z (`log.syslogd.setting` `status[enable->disable]`, logged). Its last line arrived at 04:24:38Z. One alert at **04:27:00Z**: `host=fgt.lab.internal`, `silent_s` 142, severity 4. The runs 04:28-04:31 still saw it and were suppressed. The victim was never silent (longest gap 26 s). | s5-close-capture.txt |
| SS2 | When the source sends again, the alert returns no rows | PASS. Firewall lines arrived again at 04:31:01Z (a 383 s gap). From the 04:32 run, 0 results through the last run before the stop (05:14, 43 runs). The change that turned syslog back on was never logged (limits). | s5-close-capture.txt |
| LK3 | `\| inputlookup lab_expected_sources` returns the two expected hosts, run from the Search app | PASS. 2 rows: `fgt.lab.internal` (firewall logs through the relay) and `victim` (forwarder internal logs). One definition and one file of that name, app `lab_m1`, sharing `global`, read `*`. Loaded without a restart (the user chose a live reload): the file was visible at once; the definition needed one reload of the lookup definitions. `lab_bad_ips` still returned 2 rows. | s5-lookup-load.txt |
| CF-A | Each configuration change made on the console raises one alert | PASS. Three edits of `lab_victim_host`'s comment by `admin` on the console: 04:47:21 (to a test text), 04:47:45 (cleared), 04:49:43 (the original back). **3 alerts**: two at 04:48:00 and one at 04:50:00, each `urgency=medium`, carrying `user`, `ui`, `action`, `cfgpath`, `cfgobj` and `cfgattr` (old and new value). | s5-close-capture.txt |
| CF-B | The SOAR's own work on its own test objects raises no alert | PASS. Through the pinned API connection (`soar-api` token), 120 s before CF-C: create `soar_m2_test` (10.77.99.99/32) at 04:53:02.450Z, delete it at 04:53:02.634Z, both HTTP 200. The firewall logged both (the Delete 2 s before the Add; limits). **0 alerts**: the monitor leaves out `soar-api` changes to `soar_*` addresses. | s5-config-tests-20261231T045301Z.txt |
| CF-C | A change and its restore through the API raise two alerts | FAIL, accepted (reviewer, 2026-12-31). Edit `lab_victim_host`'s comment at 04:55:02.907Z and put the original back at 04:55:03.102Z (195 ms apart), both HTTP 200. Expected 2 alerts; **1 alert** at 04:56:00Z. The firewall wrote one `Edit` line (04:55:06) whose `cfgattr` holds both changes, and the monitor alerts once per line. Both changes are in that one alert (limits, "Configuration lines can be combined or out of order"). Afterwards the address table was identical to before (16 entries, same hash), `lab_victim_host` identical in every field, `soar_m2_test` gone, and no other configuration line was logged. | s5-config-tests-20261231T045301Z.txt |
| C2 | Each monitor has one definition, in the lab app, and it loads after a restart | Capture and removal PASS; **load after a restart PENDING** (deferred to the next lab start). Before: one copy of each, made in Splunk Web (`search` app, owner `admin`). Captured into the lab app with every functional setting unchanged; the Splunk Web UI keys were not carried over, and `alert.severity = 3` was written out for the two that used that default. The three Web copies were deleted over REST (HTTP 200); afterwards 0 definitions of each in any app or on disk. The lab app file was put in place with Splunk stopped. At the next start: one definition of each (app `lab_m1`, global, scheduled), the clock-skew threshold 10 s, and a first run of each as `nobody` that can read `_internal` and the lookup. | s5-close-capture.txt, s5-webcopy-delete.txt |
