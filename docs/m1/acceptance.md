# M1 acceptance table

Every M1 test, with its result as it actually happened. Evidence paths are relative to
[evidence/M1/](../../evidence/M1/).

**Status key**

| Status | Meaning |
|---|---|
| PASS | Passed as designed. |
| PASS (revised) | Passed after the reviewer changed the test, with the reason given. |
| FAIL, accepted | Failed. The reviewer accepted the result as a recorded limit. |
| BLOCKED | Could not be done. The cause is given. |
| REPLACED | Dropped, and another test was run instead. |
| PENDING | Not run yet. |

## Step 1: isolated lab network

| Test | Passes when | Status | Evidence |
|---|---|---|---|
| Probe 1 | UTM's built-in network modes keep the attacker away from the Mac | FAIL, led to a redesign: from vmnet-host the attacker pinged the Mac and saw 6 open ports | Summary only; see the evidence index |
| Probe 2 | The redesign (QEMU `dgram` socket pairs) adds no network interface to the Mac | PASS | step1-isolation/probe2-host-interfaces-with-dgram.txt |
| Probe 3 | With dgram links: the positive control works, and every outside target is unreachable | PASS | step1-isolation/probe3-dgram-isolation.txt |

## Step 2: FortiGate first boot

| Test | Passes when | Status | Evidence |
|---|---|---|---|
| Licence | Permanent evaluation licence valid | PASS | the user's step 2 package; activation needed the GUI form (the CLI hid error 10) |
| Pings | The FortiGate reaches 10.77.10.10 and 10.77.20.10 | PASS (5/5 each, about 1 ms) | the user's step 2 package |
| Admin | Admin only on port1, only from 192.168.64.1; time zone UTC | PASS | [fortigate/step2-interfaces-and-admin.conf](../../fortigate/step2-interfaces-and-admin.conf) |

## Step 3: policies and isolation

| Test | Passes when | Status | Evidence |
|---|---|---|---|
| 3b | A blocked attempt leaves deny lines (policy 0) | PASS | step3-policies/step3-firewall-log-transcript-20261208T145546Z.txt |
| N1 | The attacker cannot reach the internet, the hotspot router or the Mac | PASS | same |
| N2 | Attacker → victim SSH passes policy 1; the victim logs the real source 10.77.10.10 (no NAT) | PASS | same |
| N3 | With policy 1 disabled, the same SSH attempt times out and is logged as a deny | PASS | same |
| N4 | Victim → 192.168.64.1:5514 passes policy 2; the Mac sees 192.168.64.4 (NAT); 5515 times out | PASS | same |
| N5 | Neither VM reaches FortiGate management, through its own gateway or through port1 | PASS (needed `local-traffic enable` to store the proof) | same |
| Direction | Victim → attacker:22 times out | PASS | same |

## Step 3e: clock check

| Test | Passes when | Status | Evidence |
|---|---|---|---|
| K1 | After a passing check, one SSH attempt shows firewall, victim and Mac times within 3 s | PASS (within 0.9 s) | step3e-clock/k1-20261208T144222Z.txt |
| K2 | After the Mac sleeps 10 min, check fails and names the FortiGate; after recovery it passes | REPLACED by K2b: the user asked to defer K2, and the reviewer did not accept "deferred" | step3e-clock/k2-before-sleep-20261208T144356Z.txt |
| K2b | A FortiGate clock set wrong makes check fail and name it; recover fixes it | PASS for detection. Method 1 was blocked: `execute time` as the restricted admin was silently ignored. Method 2 used a 120 s VM pause; check failed naming only the FortiGate. The `ntpsync` toggle did not fix the clock within 90 s, so the reviewer dropped it, and recovery became stop/start. | step3e-clock/k2b-20261208T145105Z.txt, k2b-pause-20261208T145824Z.txt |
| K3 | After shutdown and a fresh start, check passes with no fix | PASS | step3e-clock/k3-start-20261208T144616Z.txt, k3-stop-20261208T144616Z.txt |
| K4 | The `lab-ops` account cannot show policies or create an address | PASS. The scope listing also showed that the account could change system settings (`config system global` was allowed), so it was close to admin. This was reported, and the account was deleted at K5. | step3e-clock/k4-lab-ops-refusals-*, k4-lab-ops-config-scope-*, k4-revised-* |
| K5 | After `lab-ops` is deleted: its key is refused, nothing of it is left on the Mac, check passes | PASS | step3e-clock/k5-20261208T151426Z.txt, k5-show-outputs-20261208T151426Z.txt |

## Step 4: lab certificate authority and FortiGate identity

| Test | Passes when | Status | Evidence |
|---|---|---|---|
| CA build | Root and two server certificates issued; root key encrypted, passphrase only in the Keychain | PASS | step4-lab-ca/step4-build-20261208T154048Z.txt |
| Name constraints | Certificates for names outside lab.internal or the lab ranges fail verification | PASS (permitted subtree violation) | step4-lab-ca/step4-rebuild-20261208T154805Z.txt |
| Install | The FortiGate admin interface uses the lab certificate | BLOCKED by the licence. The evaluation licence runs in low-encryption mode, which allows only 512-bit RSA certificate keys. The import was refused, and nothing was installed. | step4-lab-ca/step4-install-20261208T161400Z.txt |
| T1 | An API call succeeds with the lab CA and fails without it | PASS (revised to pinning). Without the lab certificate, trust comes from the key. The right pin succeeds; a wrong pin, an impostor and a missing pin are refused. A pin across sessions failed (T1-a) because the FortiGate makes a new key about 30 s after every boot, so the pin now lasts one session. | step4-lab-ca/step4-pin-20261208T161821Z.txt, step4-close-20261216T192349Z.txt |
| S1, S2, D1–D3 | Only labtls can carry a secret; no unverified fallback; the unverified clock read cannot carry one | PASS | step4-lab-ca/step4-close-20261216T192349Z.txt; [tools/tests/test_secret_path.py](../../tools/tests/test_secret_path.py), run in CI |

## Step 5: SOAR API identity

| Test | Passes when | Status | Evidence |
|---|---|---|---|
| P1–P4 | A wrong SSH host key stops before any key or token is used | PASS (P1 first failed on a test-script parse bug, which was fixed) | step5-api-identity/step5-prepare-20261216T200845Z.txt |
| T1 | Full chain: SSH anchor → certificate fingerprint → pinned HTTPS → API call succeeds | PASS | step5-api-identity/step5-tests-20261216T202924Z.txt |
| T2a | The token creates and deletes a test address and group | PASS | same |
| T2b | The token cannot read or write policies, admins, interfaces | FAIL, accepted (reviewer, 16 December). Writes are refused (403), but the token can read interface settings, service objects, certificate metadata and system status. These reads are read-only, added by FortiOS, and cannot be narrowed, so they are recorded as a limit. | same |
| T2c | Residual: the token can change existing objects (comment on lab_victim_host changed, then reverted) | PASS (recorded as a limit) | same |
| T2d | Rotation: the old token is refused (401); the current one works | PASS | same |
| T2e | `lab-ro` reaches only get/alias/exit; show, config, execute, diagnose are refused | PASS | same |
| T2f | The token is in no evidence file, log, the repo or the clipboard | PASS (0 hits; the UTM container was not searched) | same |
| trusthost | Calls from any address other than the Mac are refused | Not testable: there is no second host on port1 | same |

## Step 6: Splunk

| Test | Passes when | Status | Evidence |
|---|---|---|---|
| S1 | TLS on 8000 and 8089: lab root and right name succeed; no lab root, a wrong name, or anything below TLS 1.2 fail | PASS | step6-splunk/step6-tests-20261216T220357Z.txt, step6-rerun-20261217T001913Z.txt |
| S2 | 8000 and 8089 only on 127.0.0.1; 5514 only on 192.168.64.1; 8088 and 9997 closed | PASS | same |
| S3 | A marked line from the victim is searchable in lab_victim | PASS (about 1 s) | same |
| S4 | Record whether Splunk can tell a fake line from the Mac from the victim's | PASS as recorded: it cannot. Both arrive from 192.168.65.1, and the host field comes from the syslog header. | same |
| S5 | After the container is recreated, the event, licence, password and configuration remain | PASS | same |
| S6 | Default password refused; no password or key in the repo, compose file or image | PASS (`docker inspect` shows the password, as expected) | same |
| S7 | Developer licence active, expiry shown | PASS | step6-splunk/step6-s7-script.sh, rerun file |
| S8 | With the VMs off, Splunk's start fails with a clear message | PASS | step6-splunk/step6-s8-20261217T004108Z.txt |
| D1 | Usage reporting off | PASS (instrumentation app disabled) | step6-splunk/step6-rerun-20261217T001913Z.txt |
| D2 | KV store failure resolved | PASS (disabled by decision; see decisions) | same |
| Health | No bulletin messages; health green | PASS | same |
| R1 | Everything running: Mac memory under 12 GB | FAIL, accepted: 13.09 and 13.21 GB used with the user's normal apps. The lab's share was 7.63 GB. Splunk stayed healthy at a 4 GB Docker limit (not OOM-killed, 0 restarts). | step6-splunk/step6-r1-session-20261222T165537Z.txt |

## Step 7: repository and CI

| Test | Passes when | Status | Evidence |
|---|---|---|---|
| C1 | A planted fake secret is refused by the hook; pushed with the hook bypassed, CI fails | PASS. The hook refused a fake FortiOS password-hash line (exit 1). Committed with `--no-verify` and pushed on a throwaway branch, it made CI fail with the rule and place only, never the value. The branch was then deleted. GitHub's own secret scanning was disabled at the time, so it did not react. | CI run 51126337087 (failure, as required) |
| C2 | CI green on the m1 branch; pull request open, not merged | PASS: pull request #1 open, not merged | CI runs 51126097237 (push) and 51126554975 (pull request) |
| C3 | Whole diff: 0 hits for secrets and personal items | PASS: main..m1 (90 files and the commit message), 0 hits with generic and personal rules. The reviewer's own check then found 5 temporary-folder paths in step 5 evidence. They are now redacted, along with 7 lines showing Claude Code's scratch folder, and a rule was added for each. | evidence/M1/README.md lists every redaction |
| C4 | A fresh clone has no hook, and the README says how to install it | PASS: in a fresh clone of m1, core.hooksPath is not set and no hook is active. README.md, tools/secret-scan/README.md and the runbook give `git config core.hooksPath tools/hooks`. | |

## Milestone check (from the M1 plan)

The plan's own D1. It is not the same test as the D1 rows in steps 4 and 6 above.

| Test | Passes when | Status | Evidence |
|---|---|---|---|
| D1 | The diagram and the three-line notes for each step are in the repository | PASS: the diagram, including the guest-agent channel, and the six step notes (steps 1 to 6) | [diagram.md](diagram.md), [step-notes.md](step-notes.md) |
