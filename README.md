# SOAR Home Lab — Wazuh · Shuffle · TheHive · VirusTotal · AbuseIPDB

A detection-to-response pipeline built from scratch on a single machine. A SIEM detects an
attack, a SOAR platform validates and enriches it, a TheHive alert is raised automatically for
an analyst to promote to a case, and containment waits for a human to approve it. Then I broke
it on purpose, documented how it failed, and fixed it.

```mermaid
flowchart LR
    A["SSH auth log"] --> B["Wazuh<br/>rule 5760 → 5763"]
    B -->|"custom-shuffle<br/>integration"| C["Shuffle<br/>timestamp gate, input gate,<br/>allowlist"]
    C --> D["VirusTotal"]
    C --> E["AbuseIPDB"]
    D --> F["Verdict"]
    E --> F
    F -->|"MALICIOUS"| G["TheHive alert<br/>created by shuffle-bot<br/>(one per IP, rule and hour)"]
    G -->|"HTTP 201 only"| H{"Human<br/>approval"}
    H -->|"approve"| I["Block IP<br/>(simulated)"]
    G -.->|"analyst promotes"| J["TheHive case"]
```

## Chaos testing, before and after

The same corrupted VirusTotal API key, fired at a known Tor exit node (`185.220.101.5`,
AbuseIPDB score 100), before and after hardening:

| Before — `ip_enrichment_v1` | After — `brute_force_response_v3` |
|---|---|
| <img src="evidence/ch09-01-dead-key-fails-open.png" width="380" alt="Dead API key: VirusTotal returns 401 WrongCredentialsError, Shuffle reports success true, verdict CLEAN"> | <img src="evidence/ch09-08-v3-dead-key-fails-closed.png" width="380" alt="Same dead key: run routed to Enrichment Failed VT, do not treat as clean"> |
| VirusTotal answers `401 WrongCredentialsError`, Shuffle still reports `success: true`, the empty count is read as 0 — and the attacker is auto-closed as **CLEAN**. | Verdicts now require HTTP 200 from both lookups, so the run goes to `Enrichment Failed VT` — *Do NOT treat as clean* — for human review. (Taken before a message-formatting fix; it prints the whole payload where it now prints only the IP.) |

All twelve before-and-after screenshots, with what each one proves: [`evidence/`](evidence/README.md).

## Highlights

- **Fully automated detection to TheHive alert in 10–12 seconds.** A Wazuh brute-force alert
  reaches Shuffle, is enriched by two threat-intel sources in parallel, and becomes a TheHive
  alert with no human involved. Measured at 10.6 s and 12.1 s from the Wazuh alert timestamp to
  TheHive's creation time. [Details](architecture.md#measured-latency) ·
  [Chapter 6](chapters/Chapter-06-SIEM-Integration.md) · [Chapter 8](chapters/Chapter-08-Case-Management-Response.md)
- **Human-gated containment with a two-identity audit trail.** The playbook pauses before the
  block. The alert is created by a service account (`shuffle-bot`); a named analyst reviews it,
  promotes it to a case, and approves the block — and Shuffle records the approver's identity.
- **Link-only phishing caught with zero reputation signal.** A typosquatted sender with a clean
  attachment scored 0 on VirusTotal for both domain and file. A Python scoring step flagged it
  anyway — typosquat of `microsoft` (+40) and an unregistered sender domain (+30) gave a score
  of 70 → PHISHING. The hash-only decision it replaced auto-closed the same email as benign.
- **Chaos-tested: found 4 fail-open defects in my own playbooks.** A dead API key, garbage
  input, a missing field and a three-character code injection each produced an auto-closed
  "clean" verdict for a known attacker or a malicious email. Each is fixed and re-tested in the
  playbook it affected. [Results below](#chaos-testing)
- **M0: four more gaps closed, each with a test that showed it first.**
  - The approval gate now needs TheHive's 201.
  - The dedup key has an hour in it.
  - A failed lookup in the phishing playbook is no longer read as "zero detections".
  - RDAP's outcomes are told apart.

  Where v3 could be tested, each fault was shown there first, then shown closed in v4: acceptance
  tests B1–B6 and P1–P9, with a prediction written before each run. [Design note](docs/m0-design-note.md)
  · [brute-force v4](playbooks/brute_force_response_v4.README.md) · [phishing v4](playbooks/phishing_triage_v4.README.md)
- **Exports are scrubbed before they're published.** Shuffle exports keys typed into node fields
  as plaintext, so I wrote a [scrubber](tools/scrub_workflow.py) that redacts API keys, webhook
  IDs and email addresses, and refuses to write its output if any known secret survives.

## Hands-on labs

Nine chapters, each a lab built and tested on this machine. Chapters 1–2 are design exercises;
3–9 are hands-on. Each chapter file keeps its original text, with correction notes where a later
chapter found a mistake. Screenshots are in [`chapters/`](chapters/), named `labN-*.png`.

| # | Chapter | What gets built | Evidence |
|---|---|---|---|
| 1 | [**SOC & Incident Response Foundations**](chapters/Chapter-01-SOC-Foundations.md) | Paper lab: maps a full manual phishing triage, step by step, to find where the analyst's time goes. | — |
| 2 | [**SOAR Core Concepts**](chapters/Chapter-02-Core-Concepts.md) | Paper lab: designs a malware-alert playbook — orchestration vs automation vs response, and where a human gate belongs. | — |
| 3 | [**Building Your Lab**](chapters/Chapter-03-Building-Your-Lab.md) | Deploys Shuffle in Docker, activates the VirusTotal app and runs the first automated lookup. Records the real setup failures (memory, disk, overlay network). | [containers up](chapters/lab3-docker-ps.png) · [first VT call](chapters/lab3-workflow-success.png) |
| 4 | [**Your First Real Playbook**](chapters/Chapter-04-Your-First-Real-Playbook.md) | Builds `ip_enrichment_v1`: webhook trigger, VirusTotal and AbuseIPDB in parallel (AbuseIPDB via raw HTTP), a join, and conditioned CLEAN / MALICIOUS verdicts. | [canvas](chapters/lab4-workflow-canvas.png) · [8.8.8.8 → clean](chapters/lab4-clean-run-8888.png) · [Tor exit → malicious](chapters/lab4-malicious-run-tor.png) |
| 5 | [**Phishing Response Automation**](chapters/Chapter-05-Phishing-Response-Automation.md) | Builds `phishing_triage_v1`: refangs and extracts IOCs from an email body, checks sender domain and attachment hash, and branches on the hash using the EICAR test file. | [canvas](chapters/lab5-workflow-canvas.png) · [IOC extraction](chapters/lab5-malicious-extract-iocs.png) · [phishing verdict](chapters/lab5-malicious-verdict.png) |
| 6 | [**SIEM Integration**](chapters/Chapter-06-SIEM-Integration.md) | Deploys Wazuh alongside Shuffle, tests detection with `wazuh-logtest`, writes the integration script, and gets a real correlated alert (rule 5763) to fire the playbook with no human. | [rule 5763 alert](chapters/lab6-alert-5763-dashboard.png) · [Wazuh-triggered run](chapters/lab6-trophy-wazuh-triggered-exec.png) |
| 7 | [**Python for SOAR**](chapters/Chapter-07-Python-for-SOAR.md) | Adds a Python risk-scoring node — typosquat check, domain age via RDAP, weighted score — that catches link-only phishing with zero reputation signal (score 70). | [risk scoring](chapters/lab7-killshot-risk-scoring.png) · [VT domain: 0](chapters/lab7-killshot-vt-domain-clean.png) · [regression](chapters/lab7-regression-benign.png) |
| 8 | [**Case Management & Response Actions**](chapters/Chapter-08-Case-Management-Response.md) | Adds TheHive: the playbook raises an alert as a service account, then pauses for human approval before a simulated block. The analyst promotes the alert to a case. | [alert by shuffle-bot](chapters/lab8-alert-detail-shufflebot.png) · [waiting for approval](chapters/lab8-execution-waiting.png) · [case](chapters/lab8-case-promoted-metrics.png) |
| 9 | [**Playbook Design at Scale**](chapters/Chapter-09-Playbook-Design-at-Scale.md) | Chaos-tests its own playbooks — dead API key, garbage input, code injection — finds them failing open, and hardens `brute_force_response_v3` to fail closed. | [dead key → clean](chapters/lab9-chaos1-deadkey-failopen.png) · [injection crash](chapters/lab9-chaos3-injection-crash.png) · [v3 fails closed](chapters/lab9-v3-deadkey-failclosed.png) |

The closing work — hardening the phishing playbook against injection, fixing the TheHive dedup
key, and packaging this repo — is documented in [`evidence/`](evidence/README.md) (screenshots
`ch10-*`) rather than a chapter file. So is M0, the hardening that produced the v4 playbooks:
see the [design note](docs/m0-design-note.md) and the M0 evidence folders.

## Architecture

| System | Role | In this lab |
|---|---|---|
| **Wazuh** | SIEM: decoding, correlation, alerting | 4.14.8, single node |
| **Shuffle** | SOAR: runs the playbooks | self-hosted, Docker |
| **VirusTotal** | IP, domain and file-hash reputation | API v3, free tier |
| **AbuseIPDB** | crowd-sourced IP abuse score | API v2, free tier |
| **TheHive** | case management: alerts, cases, observables | 5.4 |

Full diagram, payload contract, decision points, identities and networking:
**[architecture.md](architecture.md)**.

## Playbooks

| Playbook | Triggered by | What it does |
|---|---|---|
| [`brute_force_response_v4`](playbooks/brute_force_response_v4.json) | Wazuh rule 5763 via the integration (**live**) | v3, plus: rejects alerts without a valid Wazuh timestamp; keys the TheHive alert by IP, rule and UTC hour; asks for approval only after TheHive returns 201, sending duplicates and failures to their own endings. **[Playbook README](playbooks/brute_force_response_v4.README.md)** |
| [`phishing_triage_v4`](playbooks/phishing_triage_v4.json) | a reported email posted to a webhook | v3, plus: every lookup reports a state as well as a value; a clean verdict needs every check to have answered, otherwise `NEEDS_REVIEW`; `none` declares a mail with no attachment; six RDAP outcomes. Scoring code is tested offline in [`tests/`](tests/). **[Playbook README](playbooks/phishing_triage_v4.README.md)** |
| [`brute_force_response_v3`](playbooks/brute_force_response_v3.json) | — (retired 2026-12-05) | Kept as the "before" for M0. Validates the source IP, checks an allowlist, enriches with VirusTotal + AbuseIPDB in parallel, opens a TheHive alert, and waits for approval before a (simulated) block. **[Playbook README](playbooks/brute_force_response_v3.README.md)** |
| [`phishing_triage_v3`](playbooks/phishing_triage_v3.json) | — (superseded) | Kept as the "before" for M0. Validates sender domain and attachment hash, extracts and refangs IOCs, checks domain and hash reputation, then scores the email in Python: typosquat detection, domain age via RDAP, weighted risk score. |
| [`ip_enrichment_v1`](playbooks/ip_enrichment_v1.json) | a webhook carrying an IP | The original enrichment playbook. **Kept unfixed** as the baseline the chaos tests were run against. |

The Wazuh side lives in [`integrations/`](integrations/): the
[payload adapter](integrations/custom-shuffle) that reshapes Wazuh alerts for the playbook, and
the [integration config](integrations/ossec-integration.xml), which subscribes to the
`authentication_failures` rule group at level 10 rather than to a single rule ID.

## Chaos testing

Each test was run against the playbook where the defect lived, then repeated against its
hardened successor. Screenshots of every before and after are in [`evidence/`](evidence/README.md).

| Test | Found in | Before | Fixed in | After |
|---|---|---|---|---|
| Corrupt the VirusTotal API key | `ip_enrichment_v1` | HTTP 401, but Shuffle reported the node as successful; empty count read as 0 → **CLEAN** for a known Tor exit node | `brute_force_response_v3` | Verdicts require HTTP 200 from both lookups → `Enrichment_Failed_VT`, human review |
| Send `"src_ip": "not-an-ip"` | `ip_enrichment_v1` | VirusTotal 404, AbuseIPDB 422 → **CLEAN** | `brute_force_response_v3` | Rejected at the input gate, **zero API calls** |
| Omit `src_ip` entirely | `ip_enrichment_v1` | AbuseIPDB called with an empty IP → **CLEAN** | `brute_force_response_v3` | Rejected at the input gate, zero API calls |
| Put `"""` in the sender domain | `phishing_triage_v2` | Closed a string inside the Python scoring code → syntax error → crash read as **BENIGN** | `phishing_triage_v3` | Rejected at the input gate; the scoring code never runs |

`ip_enrichment_v1` is kept unfixed as the baseline. The dead-key fix reached the phishing
playbook in M0: in `phishing_triage_v4`, a dead key ends in `NEEDS_REVIEW` with both failed
lookups named, where v3's code returned `LIKELY_BENIGN` for the same inputs.

Two lessons came out of this that weren't in the plan:

- **Shuffle reports `success: true` on HTTP 401, 404 and 422.** The request completed, so the
  node "succeeded". Fail-closed checks have to test the status code, not the success flag.
- **Validate input as data, not code.** The injection existed because Shuffle substitutes
  variables into Python source as text. Escaping only raised the bar — triple quotes took three
  characters to break instead of one. The fix was an allowlist pattern checked in an edge
  condition, which compares the value as data and never executes it. Enterprise platforms solve
  the same problem by passing script inputs as arguments
  (`demisto.args()` in Cortex XSOAR, function parameters in Splunk SOAR custom functions).

## Measured results

| Metric | Value |
|---|---|
| Detection → TheHive alert | 10.6 s and 12.1 s across two runs |
| SSH failures before the brute-force rule fires | 10 from one IP within 120 s — the rule says `frequency="8"`, but it fired on the 10th |
| Brute-force rules covered by the integration's group subscription | 52 correlated `authentication_failures` rules at level ≥ 10 |
| Known-malicious Tor exit `185.220.101.5` | VirusTotal 10–12 malicious engines over three weeks of testing; AbuseIPDB 100 |
| Gated input, allowlisted or invalid | 0 API calls spent |

TheHive's alert view shows a detection time of "< 1 second". That measures from the alert's
`date` field, which this pipeline doesn't set, so TheHive fills in the moment the alert arrived.
The end-to-end figure above comes from comparing the Wazuh and TheHive timestamps directly.

## Design decisions

- **Correlated alerts only.** Wazuh rolls single failed logins (rule 5760, level 5) into one
  brute-force alert (rule 5763, level 10). The SOAR subscribes to the correlated alert — one
  playbook run per attack, not per password guess.
- **Multi-source enrichment.** No single field is trusted. `8.8.8.8` carries a 2023 threat-feed
  entry naming it an AsyncRAT C2 server, 59 community "malicious" votes and 198 abuse reports —
  and is Google's public DNS. The decision uses computed scores, and known infrastructure is
  allowlisted before any lookup.
- **Service account for automation.** The SOAR authenticates to TheHive as a service account
  that has no password and can't log in to the UI. Anything it does is attributable to the
  automation, never to a person.
- **Deduplication key.** The TheHive alert's `sourceRef` combines rule ID, source IP and the UTC
  hour in which Wazuh's rule fired. TheHive rejects a repeat within the hour with a 400, which the
  playbook recognises as a duplicate and ends without a new approval request. A continuing attack
  gets a fresh alert, and a fresh look, the next hour. Tested in M0 (B3, B4).
- **Gate the destructive step.** Investigation is automated; containment is not.

## Findings and limitations

The honest section: known gaps, found in testing or by reading the code.

### Fixed in v4 (M0)

| Gap in v3 | Fixed in | Test that showed it, then showed it closed |
|---|---|---|
| **The phishing playbook didn't check its VirusTotal lookups.** A failed lookup's count defaulted to 0, so a dead key closed a mail as benign. | `phishing_triage_v4`: every lookup has a state; a clean verdict needs every check answered, otherwise `NEEDS_REVIEW` | P1, P2 |
| **An RDAP timeout scored like an unregistered domain** (+30 for both). | `phishing_triage_v4`: six RDAP outcomes; a failed lookup adds no points and goes to review | P4, P5, P7 |
| **TheHive alert creation wasn't status-checked.** With TheHive down, a block could be approved with no alert on record. | `brute_force_response_v4`: approval only after HTTP 201; failures end at `TheHive_Failed` | B2a, B2b |
| **Deduplication was untested and had no time in its key.** Repeats reached the approval gate anyway. | `brute_force_response_v4`: hour bucket in `sourceRef`; duplicates end at `Duplicate_Alert` | B3, B4 |

### Known limits

- **Large VirusTotal reports fail in Shuffle.** Shuffle replaces results over its size limit
  (somewhere between 22 KB and 38 KB) with "Result too large to handle", so no status arrives. In
  v4 that is a failed lookup and goes to review. But many real malware reports are larger than
  EICAR's, so the attachment signal can be missing exactly where it matters most.
- **A missing Wazuh timestamp is invisible to the SOC.** v4 rejects the alert before TheHive. That
  fails closed for the playbook, but nothing is raised: the only trace is `Rejected_Timestamp` in
  Shuffle.
- **Failures are recorded only in Shuffle.** `TheHive_Failed` and `Rejected_Timestamp` notify nobody;
  retries are manual.
- **`rule_id` and `full_log` are not validated** before being pasted into the TheHive alert's JSON
  body. A quote in either breaks the request, which ends at `TheHive_Failed`.
- **Hour buckets have edges.**
  - Two alerts can appear around an hour boundary.
  - A long attack accumulates approval requests.
  - The bucket ignores the analyst's decision.
- **The phishing playbook trusts the payload's sender** to say truthfully whether an attachment
  exists (`none`).
- **The service account holds TheHive's `analyst` profile**, which is more than it needs, and no
  account in use can delete alerts.
- **Shuffle index split.** After an index rollover on 2026-12-02, workflows saved earlier can keep
  serving an old copy, so edits to v3 don't reach its runs. That is why B2a has no v3 "before".
  Both v4 playbooks exist as single copies, and every edit was confirmed with a real run.
- **The typosquat check can be bypassed by subdomain.** `microsoft.login-verify.xyz` contains
  the brand name, so the check's exemption for genuine brand domains lets it through — even
  though the domain actually registered is `login-verify.xyz`. The fix is to compare against
  the registrable domain. *(Found by reading the code; not run.)*
- **Low-and-slow brute force is invisible.** An attacker who stays under ten failures per
  120 seconds per IP, or spreads attempts across many IPs, never triggers the correlated rule.
- **The brute-force verdict uses VirusTotal alone.** AbuseIPDB must answer successfully and its
  score is shown to the analyst, but it doesn't influence the decision.
- **IPv4 only.** IPv6 sources are rejected rather than enriched.
- **The phishing input gate is case-sensitive.** A sender domain or hash in capitals is rejected
  as invalid. That fails safe, but would flood the queue with false rejections on real mail.
- **Lab, not production.** Attacks are replayed log lines, the firewall block is simulated,
  phishing reports are posted directly rather than received from a mail gateway, and
  thresholds have never been measured against real analyst outcomes.

## Mapping to enterprise SOAR

| This lab | Splunk SOAR | Cortex XSOAR |
|---|---|---|
| Shuffle workflow | Playbook | Playbook |
| App + configured credentials | App + Asset | Integration + Instance |
| `$exec` trigger data | Container + artifacts | Incident context |
| TheHive observable | Artifact | Indicator |
| Execute Python node | Custom function | Automation script |
| User Input approval gate | Prompt block | Manual / conditional task |
| `sourceRef` deduplication | `source_data_identifier` | Pre-process rules |
| Service account `shuffle-bot` | Automation user | Integration credentials |

## M1: firewall lab (FortiGate, Splunk)

A second lab, built on the same Mac, that gives M2 real network attacks to detect. An attacker VM
and a victim VM sit on isolated segments behind a FortiGate-VM, and the victim's logs go to Splunk.
- The FortiGate allows exactly two paths: attacker → victim SSH (no NAT, so the victim logs the real
  source) and victim → Splunk syslog.
- Every other attempt is denied and logged.
- The SOAR's API identity can touch address objects only. Its token is sent only after the
  FortiGate's HTTPS key is pinned, through a chain that starts at the FortiGate's SSH host key.

| | |
|---|---|
| Diagram and paths | [docs/m1/diagram.md](docs/m1/diagram.md) |
| Decisions, and what was ruled out | [docs/m1/decisions.md](docs/m1/decisions.md) |
| Acceptance table, with every result as it happened | [docs/m1/acceptance.md](docs/m1/acceptance.md) |
| Limits | [docs/m1/limits.md](docs/m1/limits.md) |
| Runbook | [docs/m1/runbook.md](docs/m1/runbook.md) |
| FortiGate configuration | [fortigate/](fortigate/) |
| Splunk | [splunk/](splunk/) |
| Evidence (redacted) | [evidence/M1/](evidence/M1/) |

Not everything passed:
- The memory target (R1) failed and was accepted.
- The evaluation licence blocked the lab certificate on the FortiGate, so trust moved to key pinning.
- The clock test that was planned (K2) was replaced by K2b.

## M2: telemetry and detections (in progress)

The lab's logs flow into Splunk, each by a path whose limits are written down; two detections follow.
- Session 1 (log paths): the victim's SSH log reaches Splunk through a universal forwarder, with
  certificates on both ends; Splunk accepts only the victim's certificate. The FortiGate's own logs
  arrive by UDP syslog in their own index. 0 of 200 test lines were lost, and API changes show up
  under the `soar-api` account.

| | |
|---|---|
| Overview, sessions, log paths | [docs/m2/README.md](docs/m2/README.md) |
| Decisions, and what was ruled out | [docs/m2/decisions.md](docs/m2/decisions.md) |
| Acceptance table | [docs/m2/acceptance.md](docs/m2/acceptance.md) |
| Limits, and what the logs do not say directly | [docs/m2/limits.md](docs/m2/limits.md) |
| Evidence (redacted) | [evidence/M2/](evidence/M2/) |

## Repository layout

```
├── README.md
├── architecture.md          diagram, data contract, decision points, measurements
├── .github/workflows/ci.yml secret scan over the full history, tests, file validity (read-only)
├── chapters/                all nine chapters (1–9) with their screenshots and correction notes
├── docs/
│   ├── m0-design-note.md    the six M0 decisions: what, alternatives, why, accepted limits
│   ├── m1/                  M1 diagram, decisions, limits, acceptance table, runbook
│   └── m2/                  M2 decisions, limits, acceptance table, session notes
├── evidence/                test evidence with an index (M0 screenshots; M1 and M2 redacted transcripts)
├── fortigate/               FortiGate configuration as applied, M1 and M2 (no serial, no hashes)
├── integrations/
│   ├── custom-shuffle       Wazuh → Shuffle payload adapter (forwards the alert timestamp)
│   └── ossec-integration.xml
├── playbooks/               sanitized Shuffle exports, a README per v3/v4 brute-force and v4 phishing playbook
├── splunk/                  Splunk: compose file, the read-only lab app, the victim's forwarder app (M2)
├── tests/                   offline tests for the phishing v4 scoring code
└── tools/
    ├── scrub_workflow.py    redacts secrets from exports; fails closed
    ├── lab-session/         M1: start, check (clocks), recover, stop
    ├── lab-relay/           M2: the firewall's syslog relay (UDP on the lab address -> Splunk TCP on loopback)
    ├── lab-ca/              M1: lab certificate authority with name constraints; M2: client certificates
    ├── labtls.py, lab-pins  M1: pinned TLS, the only path for secret-bearing calls
    ├── lab-token            M1: FortiGate API token in the login Keychain
    ├── lab-hosts            M1: lab names to addresses, for scripts
    ├── secret-scan/         lab-scan rules and scanner (hook and CI)
    ├── hooks/pre-commit     runs lab-scan on staged files
    └── tests/               secret-path and lab-scan tests (run in CI)
```

## Before you commit: install the scan hook

A clone never brings git hooks with it, so install it once per clone:

```sh
git config core.hooksPath tools/hooks
```

The hook scans everything staged and refuses the commit on a hit. It also needs a personal rules file
outside the repo (`~/.config/lab-scan/personal.rules`; it may be empty). See
[tools/secret-scan/README.md](tools/secret-scan/README.md). CI runs the same generic rules over the
whole history on every push and pull request.

## Running it yourself

Every playbook export is sanitized: API keys appear as `<REDACTED:…>` placeholders and webhook
IDs are replaced with dummy UUIDs. In outline:

1. Deploy Shuffle, Wazuh (single node) and TheHive 5 in Docker. On one machine, Wazuh's host
   ports 9200 and 1514 clash with Shuffle's and must be remapped.
2. Import the v4 playbook JSON into Shuffle and replace each placeholder with your own key.
3. Install [`integrations/custom-shuffle`](integrations/custom-shuffle) in the Wazuh manager and
   add the [integration block](integrations/ossec-integration.xml), pointing `hook_url` at
   `brute_force_response_v4`'s webhook. v4 rejects alerts without the `timestamp` this script
   sends, so the script and the playbook must be deployed together.
4. Create a TheHive service account for the SOAR and use its API key in the alert node.

[`architecture.md`](architecture.md) documents the ports, networking and payload format.

## Lab environment

Apple Silicon MacBook Air (16 GB, 10 GB allocated to Docker). All five systems run locally;
only the VirusTotal and AbuseIPDB lookups leave the machine.
While M1 runs, Docker is limited to 4 GB and the M0 stack is parked (see
[tools/lab-session/README.md](tools/lab-session/README.md) for the way back).
