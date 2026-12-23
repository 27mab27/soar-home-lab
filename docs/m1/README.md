# M1: firewall lab

An isolated attacker and victim behind a FortiGate-VM, with the victim's logs going to Splunk, all on
one Mac. M1 builds the lab and proves its boundaries. M2 adds detections on it.

| Document | What it holds |
|---|---|
| [diagram.md](diagram.md) | The lab, its only two allowed paths, and the guest-agent channel |
| [decisions.md](decisions.md) | Each design decision, why, and what was ruled out |
| [acceptance.md](acceptance.md) | Every test with its real result, including the failed, replaced and blocked ones |
| [limits.md](limits.md) | What the lab does not do, or does only partly |
| [runbook.md](runbook.md) | Start, check, stop, token rotation, the way back to M0 |
| [step-notes.md](step-notes.md) | Three lines per step: what it does, why, what breaks it (how they were written is stated at the top) |
| [retro.md](retro.md) | My three retro lines at the close of M1 |

Steps:
1. Isolated network.
2. FortiGate first boot.
3. Policies and logging, then the clock check (3e).
4. Lab certificate authority and FortiGate identity.
5. SOAR API identity.
6. Splunk.
7. This repository and its CI.

Related folders:
- [fortigate/](../../fortigate/): the configuration as applied.
- [splunk/](../../splunk/): the compose file and the lab app.
- [tools/](../../tools/): lab-session, lab-ca, labtls, lab-token and the scanner.
- [evidence/M1/](../../evidence/M1/): redacted transcripts.
