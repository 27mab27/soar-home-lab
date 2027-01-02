# M2 evidence

Transcripts and scripts from the M2 tests, copied from the raw evidence folder on the lab Mac
(`~/VMs/m2-evidence`, which stays outside the repo). Same rules as M1:
- Every copy went through a redaction script that replaces personal values with a label.
- The script refuses to copy a file that still matches any scan rule afterwards.
- Apart from the replacements listed below, every file is byte-for-byte the raw one.
- Times are UTC. The test IDs are explained in [docs/m2/acceptance.md](../../docs/m2/acceptance.md).

Both evidence folders are add-only: a file, once added, is never changed, renamed or deleted, and a
correction is a new file. Since session 5 this is enforced. On the Mac, every file in the raw folder is
immutable (`chflags uchg`) and the folder is append-only (`chflags uappnd`). Its `__pycache__` is sealed,
so Python cannot write bytecode there (`s5-evidence-seal.txt`). In the repo, CI fails a change that
modifies, renames or deletes a file under `evidence/`; these README indexes are the exception, because
they gain a section each session. CI writes no bytecode.

The FortiGate's hostname and `devid` are its serial. Every script printed them as `<serial>`, so no
file holds the serial. Secrets were never printed: no token, password or private key reaches these
files. The API token went only into the Authorization header of a pinned connection (L1e), and the
victim's private key never left the victim.

## Not copied, and why

| Raw file | Why it is not here |
|---|---|
| curate-m2s1.py | The redaction script itself; it is not evidence |
| curate-m2s2.py | The same, for session 2: it copies an explicit list of files |
| curate-m2s3.py | The same, for session 3 |
| curate-m2s3b.py | The same, for session 3b |
| curate-m2s4.py | The same, for session 4 |
| curate-m2s5.py | The same, for session 5 and the D3 overnight test |
| curate-m2s5.py.tmp.\* (2 files) | Left by the editor that saved `curate-m2s5.py` after the folder became append-only: it could neither rename nor remove its temporary copies. One is the script before its one fix (the serial check now allows the masking regex itself), the other is identical to the final script. Kept and sealed, as the rule requires |
| s5-\*-SHA256SUMS.txt (5 files) | Checksums of the raw files, taken as each set was made; the redacted copies here would not match them |
| s5-recover-attempt1-stopped.txt | Empty: the first `recover` run was stopped at once because its log was buffered, before it printed anything (attempt 2 is here) |
| s4-dupes-before\*.txt, s4-dupes-after-recreate.txt, s4-delete.txt, s4-webcopy-removed.conf | Folded into the curated `s4-dedup.txt` |
| s3b-dupes-before.txt, s3b-dupes-after-\*.txt, s3b-delete.txt, s3b-webcopy-removed.conf, s3b-history-0-before.txt, s3b-bursts.json | Intermediate files folded into the curated `s3b-dedup.txt`, `s3b-history-28dec.txt` and `s3b-bursts.txt` (the `.json` is the machine-readable twin of the bursts transcript) |
| s2-r2-capture-\*.pcap, s2-r3-capture-\*.pcap, s2-r4-capture-\*.pcap, s2-dryrun-capture.pcap | Packet captures of the firewall's syslog, the ground truth for R2-R4. Every datagram contains the firewall's hostname and `devid`, which are its serial. The transcripts give their counts |

## Replaced in the copies

| Item | Label in the copies | Why | Count |
|---|---|---|---|
| The Mac's home folder in paths | `~/` | It contains the account name | 6 in session 1, 4 in session 2, 0 in session 3, 1 in session 3b, 0 in session 4 (its two Splunk start transcripts, s4-lookup-load.txt and s4-recreate.txt, were written with `~/` already in place), 2 in session 5 (in two scripts) |

Lab addresses (192.168.64.0/24, 10.77.0.0/16), Docker's addresses (192.168.65.1, 172.21.0.2),
certificate serials and fingerprints, the machine ID in journal fields, and the FortiGate policy
UUIDs are kept. They identify nothing outside this lab.

## Session 1: log paths ([session1-log-paths/](session1-log-paths/))

Two files were recorded at the close of the session, from the state at that time:
`s1-victim-cert-state-*` (the key and request were made on the victim earlier, and their output was
shown on screen only) and `s1-uf-reconnect-*` (the forwarder's own log of the 18:15Z restart).

| File | What it shows |
|---|---|
| s1lib.py | Helpers used by the test scripts: Splunk REST on 127.0.0.1:8089, verified against the lab root and the name; serial masking |
| s1-victim-ports-script.py, s1-victim-ports-before-*, s1-victim-ports-after-* | The victim's connections to 5514 and 9997 before and after the user's policy 2 change |
| s1-splunk-restart1-* | Splunk restarted with the M2 app configuration; 9997 not yet published |
| s1-splunk-config-check-* | Effective configuration after that restart: `sslRootCAPath`, the 9997 and 5514 inputs, and Splunk's own log of the new listeners. The TCP octet-count parsing shown here was removed later (UDP) |
| s1-splunk-health-* | Health green, 0 bulletins, 8000 and 8089 verified against the lab root. The `lab-ca verify --live` line "cannot connect" is expected: 8089 is published on 127.0.0.1 only, not on the lab address |
| s1-victim-cert-state-* | The lab CA index, the victim's client certificate (clientAuth, SAN name only), the key and certificate on the victim |
| s1-uf-push-*, s1-uf-install-*, s1-uf-configure-* | The forwarder package: SHA-512 against Splunk's published value on the Mac and on the victim, the install, the repo app and the certificate put in place |
| s1-splunk-publish-9997-* | 9997 published on 192.168.64.1 only |
| s1-o1-other-cert-*, s1-o1-script.py, s1-o1-* | O1 and the extra O1c, with Splunk's own log lines for each refusal |
| s1-uf-start-*, s1-final-state-* | The forwarder started: its connection, how it reads the journal, its memory use, no new listening port |
| s1-l1a-script.py, s1-l1a-*, s1-l1a-followup-* | L1a: a failed SSH login on the victim, in `lab_victim` |
| s1-splunk-udp-*, s1-uf-reconnect-* | 5514 changed to UDP; the forwarder's quarantine and reconnect after that restart |
| s1-fgt-arrival-* | The first firewall lines in `lab_fortigate` |
| s1-l1b-*, s1-l1c-*, s1-l1d-*, s1-l1e-* (scripts and transcripts, with follow-ups) | L1b to L1e |
| s1-second-half-state-* | Everything in `lab_fortigate` in the first hour, including the forwarder's 30 s reconnect lines |

## Session 2: the firewall log relay ([session2-relay/](session2-relay/))

`s2lib.py` imports `s1lib.py` from session 1. The scripts that start with a `check` print its table.

| File | What it shows |
|---|---|
| s2-prep-udp-forward.txt | Raw notes on Docker Desktop's UDP fault (limits): the symptom and the nine probe containers |
| s2lib.py | Helpers: the relay's status file, the packet capture on bridge100 and its parser, the capture-against-Splunk comparison by `eventtime`, the denied SYNs from the attacker |
| s2-switch-script.py, s2-switch.txt | The switch to the relay: relay start, Splunk stop, the three app files, Splunk start; `docker port`, the Mac's sockets, btool, check |
| s2-relay-tests-script.py, s2-r1.txt to s2-r4.txt | R1 to R4 |
| s2-port-check.py, s2-shuffle-ports-before.txt, s2-shuffle-rm.txt, s2-shuffle-ports-after.txt | The old Shuffle services: 33333-33340 on every interface before and after their removal. Only loopback and lab addresses are printed; the others are labelled by interface |
| s2-recover-script.py, s2-recover.txt | After splunkd stopped by itself: Splunk restarted alone, the relay's 5,735 queued lines handed over, Splunk's count against the relay's. The script's note that no `Shutdown complete` line was expected is right; the line it found was an old one (acceptance) |
| s2-recover-clock.txt | `lab-session recover`: m1-victim's clock set, then check |
| s2-fd-leak-script.py, s2-fd-leak.txt | Why splunkd stopped: its log lines at the crash, and the resource-usage helper's open files in every run since 2026-12-16. pid 1837 appears twice because two runs got the same pid, so its rate is not meaningful |

## Session 3: SSH brute-force detection ([session3-ssh-brute-force/](session3-ssh-brute-force/))

`s3-tests-script.py` imports `s1lib.py` (session 1) and `tools/lab-attack`. The attack runs are real
failed logins against the victim only; the tool prints the check table, which is trimmed from these
captures (shown once per run).

| File | What it shows |
|---|---|
| s3-tests-script.py | The four tool tests (T1-T4; filenames keep the old `d` for history) and how each is verified: the driver's target refusal, the victim's sshd lines, and the detection's own SPL against `lab_victim` |
| s3-d1d2d3.txt | T1 the driver refuses a forged target; T2 one failed login reaches `lab_victim`; T3 an injected username is logged verbatim and the anchored rex still reads the real `src` |
| s3-d4.txt | T4 a burst of 8; the detection (`lab_ssh_bruteforce` SPL) returns one row for the source, and a window before the burst returns none |
| s3-d4-isolation.txt | The T4 window broken down by user: the burst user alone is 8; the other two are T2 and T3, all from one source — why the detection's `failures` is 10 across 3 users |

## Session 3b: dedup, severity, and proof it fires once ([session3b-ssh-brute-force/](session3b-ssh-brute-force/))

The PR #5 follow-up. The scripts read Splunk's REST on 127.0.0.1:8089 (`s1lib.py` helpers) and run the
attack tool; the alert tests count only what Splunk itself recorded as fired. The attack runs are real
failed logins against the victim only.

| File | What it shows |
|---|---|
| s3b-dupes-script.py | Lists every saved search named `lab_ssh_bruteforce` across all apps and owners (REST, on-disk `.conf`, `btool`) |
| s3b-dedup.txt | Item 1–2: before, two definitions (Splunk-Web copy + lab app); the REST delete of the Web copy and the stanza it removed; after the recreate, exactly one (the lab app, global, scheduled, severity 3) |
| s3b-recreate.txt | Item 2: Splunk stopped cleanly and the container recreated (old/new container id), started through `lab-session` |
| s3b-bursts-script.py, s3b-bursts.txt | Item 3: three bursts of 8, >12 min apart, ending at different seconds; each raises exactly one triggered alert (Triggered Alerts + `_audit`), with latency from the 5th failure and from the burst end |
| s3b-history-script.py, s3b-history-bursts.txt | The same three bursts from Splunk's history: 3 Triggered Alerts, 3 `_audit` fired, and `scheduler.log` 3 fired / 8 suppressed — one alert per burst, the rest suppressed by the per-`src` rule |
| s3b-history-28dec.txt | The 28 December fired alerts Splunk still retains (corroborates the D1/D4 row: `event_id` `7abe1487…`) |
| s3b-newline-script.py, s3b-newline.txt | Item 6: a login whose username carries a newline + a forged `Failed password … from 6.6.6.6 …` line is refused by the OpenSSH client; nothing reaches the victim, `6.6.6.6` never appears |

## Session 4: known-bad address contact and the shared format ([session4-bad-ip-contact/](session4-bad-ip-contact/))

The scripts use the `s1lib.py` helpers (Splunk REST on 127.0.0.1:8089). The alert tests are real connection
attempts from m1-victim to two documentation-range addresses (RFC 5737), dropped by the firewall; the SSH
burst is real failed logins against the victim only. Alerts are counted from Splunk's own history.

| File | What it shows |
|---|---|
| s4-lookup-load.txt | Splunk stopped, the lookup file and its definition placed, Splunk started |
| s4-lookup-check-script.py, s4-lookup-check.txt | LK1, LK2: the lookup from the Search app (REST, `btool`, `inputlookup` 2 rows) and exact matching (`makeresults` only) |
| s4-alert-tests-script.py, s4-alert-tests.txt | The alert tests A1-A3 from m1-victim, with the victim's UTC times (D2 was verified by the user in Splunk) |
| s4-history-script.py, s4-scheduler-bad-ip.txt | D2 from Splunk's history: one Triggered Alert with all shared fields; `scheduler.log` fired 1, suppressed 6 |
| s4-dupes-script.py, s4-dedup.txt | C1: the Splunk Web copy found and its stanza, the REST delete, then one definition of each detection before and after the recreate |
| s4-recreate.txt | The restart that loaded the captured detections, then the container recreate (old and new container id) |
| s4-action-check-script.py, s4-action-check.txt | C1: the loaded `lab_bad_ip_contact` run by hand over A1-A3: one row, `actions=deny`, the alert's `event_id`; the lookup after the recreate |
| s4-ssh-burst-script.py, s4-ssh-burst.txt | SF1: one SSH burst of 8 after the shared fields were added: one alert carrying all five, `event_id` formula unchanged |

## Session 5: monitors, and the overnight idle test ([session5-monitors/](session5-monitors/))

The scripts use the `s1lib.py` helpers (Splunk REST on 127.0.0.1:8089). Three of them change something:
- `s5-config-tests-script.py` edits the firewall through the pinned API connection (CF-B, CF-C).
- `s5-lookup-load-script.py` reloads Splunk's lookup definitions (LK3).
- `s5-webcopy-delete-script.py` removes the Splunk Web copies of the monitors.

All the others are read-only. Alerts are counted from Splunk's own history. Some transcripts come from inline scripts that
were not kept: the D3 guests and warnings files, and the `s5-sleep-*` set.

| File | What it shows |
|---|---|
| s5-d3-overnight-state-script.py, s5-d3-overnight-state.txt | D3: the lab's state at the end of the window, read only (VMs, clocks not corrected, relay, Splunk container, the VM's file table) |
| s5-d3-overnight-splunk-script.py, s5-d3-overnight-splunk.txt | D3 from Splunk: both detections' alert history, every scheduled run and gap, both searches over the whole window, firewall and forwarder continuity, relay against index, clock lag per hour, health, the open-file trend |
| s5-d3-overnight-followup-script.py, s5-d3-overnight-followup.txt | D3 follow-ups: pipeline CPU, the forwarder's warnings, `health.log`, the firewall's performance-statistics cadence |
| s5-d3-overnight-guests.txt, s5-d3-overnight-warn.txt | D3: the guests' journals and Splunk's warnings in the window |
| s5-d3-clock-offsets.txt | The clock offsets measured in D3, quoted from the files above, and the victim's drift rate |
| s5-d3-mac-capture.txt | The Mac in D3: sleep history, `caffeinate`, memory pressure and swap (the 15:31Z memory values are transcribed, and labelled so) |
| s5-sleep-state-now.txt, s5-sleep-fgt-1600.txt, s5-sleep-guests-journal.txt, s5-sleep-splunk-after-wake.txt, s5-sleep-splunk-health.txt, s5-sleep-wake-errors.txt, s5-sleep-pmset-sleep-lines.txt | Why the clock-skew search showed no firewall rows on 2026-12-30: the Mac's lid-close sleep (788 s), the firewall 785 s behind, the guests' clocks reset at wake, Splunk's missed runs and health after the wake |
| s5-skew-alert-before.txt | CS1: the clock-skew definition as it was then (threshold 5 s) and its first alert, the firewall at 785 s |
| s5-recover-attempt2-timeout.txt | `recover` waiting 5 minutes for a console shutdown that was not typed; nothing changed |
| s5-recover.txt | `recover` 11 hours later: the firewall already right (−0.1 s, its NTP), the victim set (+12.1 s), then check |
| s5-after-recover-script.py, s5-after-recover.txt | CS2, CS3: the firewall's NTP step (16:58:29Z), no gap in its lines, the victim's lag before and after its reset, the clock-skew history, health |
| s5-after-recover-relay.txt | Relay accepted = indexed (2,182) between two readings; the Splunk VM's file table |
| s5-lookup-load-script.py, s5-lookup-load.txt | LK3: the lookup definition reloaded without a restart, then `inputlookup` from the Search app (2 rows) |
| s5-config-tests-script.py, s5-config-tests-20261231T045301Z.txt | CF-B and CF-C through the pinned API connection: the time of each call, the address table before and after, the firewall's lines, the monitor's runs and alerts |
| s5-close-capture-script.py, s5-close-capture.txt | Before the close: every definition of the lab's searches and lookups across apps, the Splunk Web stanzas as written, the threshold (10 s), each monitor's full history (CS1-CS3, SS1-SS2, CF-A-CF-C), the source-silent test window |
| s5-webcopy-delete-script.py, s5-webcopy-delete.txt | C2: the threshold's history from Splunk's configuration tracker (5 s, then 10 s at 04:13:50Z); the three Splunk Web copies deleted, none left |
| s5-evidence-seal.txt | The raw evidence folder made add-only |
| s5-lab-stop.txt, s5-lab-stop-2.txt | `lab-session stop` at the close: the relay (nothing lost) and Splunk stopped cleanly; the wait for the console shutdown timed out. The second run, after the VMs were off, released `caffeinate` |
