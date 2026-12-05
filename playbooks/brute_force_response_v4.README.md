# brute_force_response_v4

Automated triage for SSH brute-force alerts. Wazuh detects the attack; this Shuffle playbook checks
the alert's timestamp and source IP, enriches the IP, and opens a TheHive alert for confirmed
attackers. It asks a human before blocking anything, and only after TheHive has confirmed that the
alert exists.

It replaces `brute_force_response_v3`, which is kept unchanged as the "before". Wazuh has posted to
v4 since 2026-12-05 01:10 UTC. Design reasoning: [`docs/m0-design-note.md`](../docs/m0-design-note.md),
Decisions 1, 2 and 6.

`brute_force_response_v4.json` is the Shuffle export, scrubbed of credentials, webhook IDs and
personal email addresses with `tools/scrub_workflow.py`.

## Trigger

- **Source:** Wazuh 4.14.8 manager, through the `custom-shuffle` integration script.
- **Subscription:** `<group>authentication_failures</group>` and `<level>10</level>`, so in
  practice rule **5763**.
- **Payload.** v4 adds `timestamp`, the moment the Wazuh rule fired, in UTC:

  ```json
  {"src_ip": "185.220.101.5", "rule_id": "5763",
   "rule_desc": "sshd: brute force trying to get access to the system. Authentication failed.",
   "level": 10, "full_log": "<original log line>",
   "timestamp": "2026-12-05T01:11:41.844+0000"}
  ```

## Integrations

| System | Node | Read / write | Call |
|---|---|---|---|
| VirusTotal v3 | `Virustotal_v3_1` | read | IP address report |
| AbuseIPDB v2 | `http_1` | read | `GET /api/v2/check?ipAddress=…&maxAgeInDays=90` |
| TheHive 5.4 | `Create_TheHive_Alert` | **write** | `POST /api/v1/alert` as service account `shuffle-bot` |
| Shuffle User Input | `Approve_Block` | human decision | pauses the run until an analyst answers |

## Decision flow

```
Webhook ─► Timestamp_Gate ─┬─ timestamp not in the exact shape ─────► Rejected_Timestamp
                           └─ valid ─► Input_Gateway ─┬─ src_ip not IPv4 / missing ─► Rejected_Input
                                                      ├─ src_ip on allowlist ───────► Verdict_Allowlisted
                                                      └─ valid ─► VirusTotal + AbuseIPDB ─► Enrichment_Results
Enrichment_Results ─┬─ VT HTTP ≠ 200 ─────────────► Enrichment_Failed_VT
                    ├─ AbuseIPDB HTTP ≠ 200 ──────► Enrichment_Failed_AbuseIPDB
                    ├─ both 200, VT malicious > 2 ─► Verdict_malicious ─► Dedup_Bucket ─► Create_TheHive_Alert
                    └─ both 200, VT malicious < 3 ─► Verdict_clean
Create_TheHive_Alert ─┬─ status = 201 ─► Approve_Block ⏸ ─► Execute_Block (simulated)
                      └─ status ≠ 201 ─► Classify_Response ─┬─ "400 | CreateError | …already exists" ─► Duplicate_Alert
                                                            └─ anything else ─────────────────────────► TheHive_Failed
```

What changed from v3:

- **Timestamp gate (new start node).** `timestamp` must match
  `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}\+0000$`. The check is an edge
  condition, so the value is compared as data before it is used inside a template.
- **Time-bucketed dedup key.** `Dedup_Bucket` takes the first 13 characters of the timestamp, so
  `sourceRef` becomes `wazuh rule <rule_id> from <src_ip> bucket <YYYY-MM-DDTHH>`. The same
  attack opens at most one TheHive alert per IP, rule and UTC hour.
- **TheHive is status-checked.** Only a 201 reaches the approval gate. `Classify_Response` joins
  status, body type and message into one line, because Shuffle edges can only AND conditions. A
  duplicate goes to `Duplicate_Alert`; any other outcome goes to `TheHive_Failed`, which prints
  the key, the status and the exception.

## Actions taken

1. **Creates a TheHive alert**, only on a MALICIOUS verdict. Type `brute-force`, source
   `wazuh-via-shuffle`, the hour-bucketed `sourceRef`, severity 3, and the attacker IP as an IOC
   observable.
2. **Blocks the attacker IP — SIMULATED.** `Execute_Block` only prints the `iptables` command. It
   runs only after a human approves, and only after a 201 from TheHive.

## Human gates

| Gate | Guards | Reached only when |
|---|---|---|
| `Approve_Block` | the firewall block | TheHive returned 201 for this run's alert |

Duplicates and TheHive failures never create an approval request. The approval form link still
needs `backend_url` rewritten to `https://localhost:3443` in this lab (see the v3 README).

## Failure modes

| Failure | Behaviour | Class | Tested |
|---|---|---|---|
| `timestamp` missing, empty, wrong format or wrong offset | `Rejected_Timestamp`; no API calls | fail closed for the playbook, **fail silent for the SOC** (Decision 6) | B6 |
| `src_ip` missing, malformed or IPv6 | `Rejected_Input`; no API calls | fail closed | B5 |
| VirusTotal non-200 (dead key) | `Enrichment_Failed_VT` → human review | fail closed | B5 |
| AbuseIPDB non-200 | `Enrichment_Failed_AbuseIPDB` → human review | fail closed | v3 |
| TheHive rejects the key (401) | `TheHive_Failed`, `Status: 401`; no approval request | fail closed | B2a |
| TheHive down (no answer) | `TheHive_Failed`, empty `Status`, `Exception: ConnectionError …`; no approval request | fail closed | B2b |
| Same IP, rule and hour again | `Duplicate_Alert`; no new alert, no approval request | by design | B3 |
| A quote in `rule_id` or `full_log` | breaks the alert's JSON body → `TheHive_Failed` | fail closed | not run |
| Approver never answers | run stays `WAITING`; no block | fail safe, stalls silently | B1 |

Shuffle marks the HTTP nodes `SUCCESS` even on a 401 or a connection error. Every decision tests
the HTTP `status`, never the node's own status.

## Known limits

- **A missing timestamp is invisible to the SOC.** If `custom-shuffle` stops sending it, every
  alert ends at `Rejected_Timestamp` in Shuffle, with no TheHive alert and no notification. The only
  guards are the hash check of the deployed script and an end-to-end run.
- **TheHive failures are recorded only in Shuffle**, with no notification. Retries are manual and
  use the same key.
- **The duplicate pattern depends on TheHive's wording.** If the message changes, duplicates land
  in `TheHive_Failed`: noisy, never silent.
- **Hour buckets:**
  - Two alerts can appear around an hour boundary.
  - Approval requests accumulate during a long attack.
  - The bucket ignores the analyst's decision.
  - The time is "rule fired", not "attack started".
- **`rule_id` and `full_log` are not validated**, and are pasted into the alert's JSON body.
- **The service account holds TheHive's `analyst` profile**, which is more than it needs. **No account
  in use can delete alerts.**
- **Script sync is manual.** The repository and container copies of `custom-shuffle` are compared
  by hash.
- **Duplicate counting is deferred** (M3).
- **Maintenance: re-exporting needs a manual step.** `TheHive_Failed`'s message has a line starting
  `Key: wazuh rule …`, which `tools/scrub_workflow.py` mistakes for an HTTP `Key:` header (AbuseIPDB
  uses one). The scrubber redacts it as `<REDACTED:HEADER_SECRET>`, and then refuses to write,
  counting it as an unredacted header. In the committed export, that one value was restored by hand
  from the live workflow and checked against it. To make future exports work unaided, either rename
  the label in Shuffle (for example `Alert key:`), or limit the scrubber's header rule to HTTP
  `headers` fields.
- Carried over from v3:
  - IPv4 only.
  - The verdict uses VirusTotal alone.
  - Thresholds have never been measured.
  - Low-and-slow and distributed attacks are invisible.
  - The allowlist lives in three edge conditions.

## Verification

Run on 2026-12-04 and 2026-12-05 under the test plan in Decision 5. Screenshots:
[`evidence/M0-brute-force-v4/`](../evidence/M0-brute-force-v4/README.md).

| Test | Setup | v3 before | v4 result |
|---|---|---|---|
| B1 | New malicious IP, everything healthy | — | `8597250c`: 201 → `Approve_Block` WAITING (aborted, never approved) |
| B2a | TheHive key set to `m0-dead-key` | not run: a v3 edit would not reach its runs (Shuffle index split) | `1bb0db90`: 401 → `TheHive_Failed`, no approval request |
| B2b | TheHive container stopped | `8916b820`: no answer, still reached `Approve_Block` | `13b4410a`: `TheHive_Failed`, `Exception: ConnectionError …`, no approval request |
| B3 | 5 identical alerts in one bucket | `445a6db1` + 4 runs: one 201 and four 400s, **all five** reached `Approve_Block` | `d3a60c51`: 201 → approval; `b40b99be`, `d371ddb6`, `f80ff2bc`, `f0763e1a`: 400 → `Duplicate_Alert`. One TheHive alert |
| B4 | Same IP and rule, next hour | `e19666dd`: 400 duplicate (no time in the key), still reached `Approve_Block` | `f16c042c` (hour 10) and `3a422745` (hour 11): both 201 → approval. Two alerts |
| B5 | Garbage IP / allowlisted IP / dead VT key | — | `245fbef0` → `Rejected_Input`; `fc5ac1ab` → `Verdict_Allowlisted`; `2b0247e1` → `Enrichment_Failed_VT` (VT 401). No VT call in the first two |
| B6 | Timestamp missing / `not-a-time` / `+0300` / injection text | — | `0e52913d`, `f04a642e`, `b1b03061`, `8d4e56b7` → `Rejected_Timestamp`, no lookups. Control `f116129a` (valid) → `Verdict_Allowlisted` |
| Cutover | Real Wazuh alert for 8.8.8.8 after switching `hook_url` to v4 | — | `8989cbd0`: real timestamp `2026-12-05T01:11:41.844+0000` passed the gate → `Verdict_Allowlisted`; v3 got no run |

- TheHive held 5 alerts before the session and 9 after: one from B3-v3, one from B3, two from B4.
- Every run that waited for approval was aborted through the API; none was approved.
- The keys changed for B5 and B2a were restored, and checked against `api-keys.txt` with the logic
  fingerprint unchanged.

## Changelog

| Date | Change |
|---|---|
| 2026-12-04 | `custom-shuffle` forwards the Wazuh `timestamp` (commit `f8dd945`). Backward compatible: v3 ignores the new field. |
| 2026-12-04 | v4 created as a copy of v3. `Timestamp_Gate` added as the start node, with `Rejected_Timestamp`. |
| 2026-12-04 | `Dedup_Bucket` added; `sourceRef` includes the UTC hour. `Create_TheHive_Alert` status-checked: 201 → approval, otherwise `Classify_Response` → `Duplicate_Alert` / `TheHive_Failed`. |
| 2026-12-05 | Acceptance tests B1–B6 passed. Wazuh `hook_url` switched from v3 to v4 at 01:10 UTC; rollback copy kept in the manager as `ossec.conf.pre-v4`. |
| 2026-12-05 | Accepted by review. v3 retired from the live path and kept as the "before". |

## Files

| File | Contents |
|---|---|
| `brute_force_response_v4.json` | Shuffle export, scrubbed with `tools/scrub_workflow.py` |
| `brute_force_response_v4.README.md` | this document |
| `../integrations/custom-shuffle` | Wazuh payload adapter, including `timestamp` |
