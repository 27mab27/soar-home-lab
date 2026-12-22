# M1 evidence

Transcripts and scripts from the M1 tests, copied from the raw evidence folder on the lab Mac
(`~/VMs/m1-evidence`, which stays outside the repo).
- Every copy went through a redaction script that replaces personal values with a label.
- The script refuses to copy a file that still matches any scan rule afterwards.
- Apart from the replacements listed below, every file is byte-for-byte the raw one.
- Times are UTC. The test IDs are explained in [docs/m1/acceptance.md](../../docs/m1/acceptance.md).

The FortiGate serial had already been replaced by `<serial>` or `FGT` when each file was captured.
Secrets were never printed in the first place: no token, password or private key reaches any of
these files.

## Not copied, and why

| Raw file | Why it is not here |
|---|---|
| probe1-vmnet-host-reaches-mac.txt | It lists the Mac's open ports. **Summary:** with UTM's vmnet-host network, the attacker pinged the Mac at 192.168.128.1 (0.5–0.7 ms) and found 6 open ports on it, so that mode was rejected for the lab (step 1). |
| step4-fgt-cert-before-restart.pem, -before-restart-2.pem, -after-restart.pem, -after-restart-2min.pem | The certificates' subject and issuer contain the FortiGate serial. A PEM is base64, so a text scan cannot see it. Their fingerprints and validity dates are in step4-lab-ca/step4-pin-20261208T161821Z.txt. |

## Replaced in the copies

| Item | Label in the copies | Why | Count |
|---|---|---|---|
| The Mac's home folder in paths | `~/` | It contains the account name | 71 |
| The Mac's per-user temporary folder (`/var/folders/…/T/`) | `<tmp>/` | Specific to this Mac. Found by the reviewer's check of the pushed branch; a scan rule for it was added afterwards. | 5 |
| Claude Code's scratch folder (`/private/tmp/claude-…`) with its session ID | `<scratch>` | Specific to this Mac, for the same reason. A scan rule for it was added at the same time. | 7 |
| The macOS account name elsewhere (for example `ls -l` owner) | `<account>` | Personal | 6 |
| The Mac's hotspot addresses (two networks used during M1) | `<hotspot-address>` | Home network | 21 |
| The Mac's tunnel (VPN) address | `<tunnel-address>` | Personal network | 4 |
| One line in step4-build: the header of the encrypted CA root key file | written without its dashes | Step 4 printed only this line, to show the key is encrypted. Without the dashes the secret scan does not flag a header that has no key under it. | 1 |

Lab addresses (192.168.64.0/24, 10.77.0.0/16), Docker's 192.168.65.1, certificate fingerprints, the
SSH host key fingerprint and the FortiGate policy UUIDs in log lines are kept. They identify nothing
outside this lab.

## Files

| File | What it shows | Replaced |
|---|---|---|
| [step1-isolation/probe2-host-interfaces-with-dgram.txt](step1-isolation/probe2-host-interfaces-with-dgram.txt) | Mac interfaces with the dgram links up: no new host interface | hotspot address → `<hotspot-address>` ×1 |
| [step1-isolation/probe3-dgram-isolation.txt](step1-isolation/probe3-dgram-isolation.txt) | positive control, then every outside target unreachable from the attacker | hotspot address → `<hotspot-address>` ×6 |
| [step3-policies/step3-firewall-log-transcript-20261208T145546Z.txt](step3-policies/step3-firewall-log-transcript-20261208T145546Z.txt) | the user's step 3 console and log lines: 3b, N1–N5, direction test | hotspot address → `<hotspot-address>` ×10 |
| [step3e-clock/check-first-20261208T144213Z.txt](step3e-clock/check-first-20261208T144213Z.txt) | the first check run | nothing |
| [step3e-clock/k1-20261208T144222Z.txt](step3e-clock/k1-20261208T144222Z.txt) | K1 | nothing |
| [step3e-clock/k2-before-sleep-20261208T144356Z.txt](step3e-clock/k2-before-sleep-20261208T144356Z.txt) | K2 baseline before the test was replaced | nothing |
| [step3e-clock/k2b-20261208T145105Z.txt](step3e-clock/k2b-20261208T145105Z.txt) | K2b method 1: `execute time` ignored | nothing |
| [step3e-clock/k2b-pause-20261208T145824Z.txt](step3e-clock/k2b-pause-20261208T145824Z.txt) | K2b method 2: 120 s pause, check fails naming the FortiGate | nothing |
| [step3e-clock/k2b-pause-script.sh](step3e-clock/k2b-pause-script.sh) | script for K2b method 2 | scratch folder → `<scratch>` ×1; home path → `~/` ×1 |
| [step3e-clock/k3-start-20261208T144616Z.txt](step3e-clock/k3-start-20261208T144616Z.txt) | K3 start | nothing |
| [step3e-clock/k3-stop-20261208T144616Z.txt](step3e-clock/k3-stop-20261208T144616Z.txt) | K3 stop | nothing |
| [step3e-clock/k4-lab-ops-refusals-20261208T135707Z.txt](step3e-clock/k4-lab-ops-refusals-20261208T135707Z.txt) | K4 first run | nothing |
| [step3e-clock/k4-lab-ops-config-scope-20261208T135719Z.txt](step3e-clock/k4-lab-ops-config-scope-20261208T135719Z.txt) | K4: what lab-ops could reach | nothing |
| [step3e-clock/k4-revised-20261208T144045Z.txt](step3e-clock/k4-revised-20261208T144045Z.txt) | K4 as run for acceptance | nothing |
| [step3e-clock/k5-20261208T151426Z.txt](step3e-clock/k5-20261208T151426Z.txt) | K5 | home path → `~/` ×6 |
| [step3e-clock/k5-show-outputs-20261208T151426Z.txt](step3e-clock/k5-show-outputs-20261208T151426Z.txt) | K5: `show system admin` and `accprofile` after deletion | nothing |
| [step3e-clock/lab-ops-profile-record.txt](step3e-clock/lab-ops-profile-record.txt) | record of the deleted lab-ops account and profile | nothing |
| [step4-lab-ca/step4-build-20261208T154048Z.txt](step4-lab-ca/step4-build-20261208T154048Z.txt) | lab CA build | key-file header line written without its dashes ×1; home path → `~/` ×12 |
| [step4-lab-ca/step4-rebuild-20261208T154805Z.txt](step4-lab-ca/step4-rebuild-20261208T154805Z.txt) | rebuild with name constraints; install attempts | scratch folder → `<scratch>` ×2; home path → `~/` ×7 |
| [step4-lab-ca/step4-rebuild-script.py](step4-lab-ca/step4-rebuild-script.py) | script for the constraint tests | scratch folder → `<scratch>` ×1; home path → `~/` ×2 |
| [step4-lab-ca/step4-install-20261208T161400Z.txt](step4-lab-ca/step4-install-20261208T161400Z.txt) | install blocked by the licence | nothing |
| [step4-lab-ca/step4-pin-20261208T161821Z.txt](step4-lab-ca/step4-pin-20261208T161821Z.txt) | T1 revised (pinning); key regenerated after boot | home path → `~/` ×7 |
| [step4-lab-ca/step4-close-20261216T192349Z.txt](step4-lab-ca/step4-close-20261216T192349Z.txt) | step 4 closing: S1, S2, D1–D3; session pin | nothing |
| [step4-lab-ca/step4-close-item1-script.py](step4-lab-ca/step4-close-item1-script.py) | step 4 closing script | home path → `~/` ×1 |
| [step4-lab-ca/step4-close-keys-script.sh](step4-lab-ca/step4-close-keys-script.sh) | step 4 closing script | scratch folder → `<scratch>` ×1 |
| [step4-lab-ca/step4-close-sigcheck-script.py](step4-lab-ca/step4-close-sigcheck-script.py) | step 4 closing script | home path → `~/` ×1 |
| [step5-api-identity/step5-prepare-20261216T200845Z.txt](step5-api-identity/step5-prepare-20261216T200845Z.txt) | P1–P4 | temp folder → `<tmp>/` ×4; home path → `~/` ×2; account name → `<account>` ×2 |
| [step5-api-identity/step5-prepare-script.py](step5-api-identity/step5-prepare-script.py) | script for P1–P4 | home path → `~/` ×1 |
| [step5-api-identity/step5-tests-20261216T202924Z.txt](step5-api-identity/step5-tests-20261216T202924Z.txt) | T1, T2a–T2f and follow-ups | temp folder → `<tmp>/` ×1; scratch folder → `<scratch>` ×1; home path → `~/` ×12; account name → `<account>` ×1 |
| [step5-api-identity/step5-tests-script.py](step5-api-identity/step5-tests-script.py) | script for T1, T2a–T2f | scratch folder → `<scratch>` ×1; home path → `~/` ×1; account name → `<account>` ×1 |
| [step5-api-identity/step5-followup-script.py](step5-api-identity/step5-followup-script.py) | follow-up script | home path → `~/` ×1 |
| [step5-api-identity/step5-followup2-script.py](step5-api-identity/step5-followup2-script.py) | follow-up script | home path → `~/` ×1 |
| [step6-splunk/step6-build-20261216T213136Z.txt](step6-splunk/step6-build-20261216T213136Z.txt) | Splunk build | home path → `~/` ×3 |
| [step6-splunk/step6-diagnosis-start2-20261216T220238Z.txt](step6-splunk/step6-diagnosis-start2-20261216T220238Z.txt) | why start 2 failed | nothing |
| [step6-splunk/step6-tests-20261216T220357Z.txt](step6-splunk/step6-tests-20261216T220357Z.txt) | S1–S6 first run; R1 at 6 GB | home path → `~/` ×6; hotspot address → `<hotspot-address>` ×2; tunnel address → `<tunnel-address>` ×2 |
| [step6-splunk/step6-tests-script.py](step6-splunk/step6-tests-script.py) | script for S1–S6, D1, D2, R1 | home path → `~/` ×1 |
| [step6-splunk/step6-markers.json](step6-splunk/step6-markers.json) | S3 marker | nothing |
| [step6-splunk/step6-s7-script.sh](step6-splunk/step6-s7-script.sh) | script for S7 | home path → `~/` ×1 |
| [step6-splunk/step6-rerun-20261217T001913Z.txt](step6-splunk/step6-rerun-20261217T001913Z.txt) | S1–S7 rerun, D1, D2, health | home path → `~/` ×2; hotspot address → `<hotspot-address>` ×2; tunnel address → `<tunnel-address>` ×2 |
| [step6-splunk/step6-rerun-script.sh](step6-splunk/step6-rerun-script.sh) | rerun script | home path → `~/` ×1 |
| [step6-splunk/step6-rerun-part2-script.sh](step6-splunk/step6-rerun-part2-script.sh) | rerun script | home path → `~/` ×1 |
| [step6-splunk/step6-s8-20261217T004108Z.txt](step6-splunk/step6-s8-20261217T004108Z.txt) | S8 | nothing |
| [step6-splunk/step6-close-docker-20261217T004326Z.txt](step6-splunk/step6-close-docker-20261217T004326Z.txt) | M0 stack parked; Docker 4 GB | account name → `<account>` ×2 |
| [step6-splunk/step6-r1-session-20261222T165537Z.txt](step6-splunk/step6-r1-session-20261222T165537Z.txt) | session start, check, R1 at 4 GB | home path → `~/` ×1 |

Step 2 has no file here. It was the user's console work, and its result is the configuration in
[fortigate/](../../fortigate/).
