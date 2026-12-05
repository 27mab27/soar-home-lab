# M0 design note: hardening the v4 playbooks

M0 closed four gaps found by observation in the v3 playbooks:

1. The approval gate never confirmed that TheHive had created the alert.
2. The deduplication key had no time in it.
3. The phishing playbook treated a failed lookup as "zero detections".
4. RDAP gave one outcome for three different causes.

Each decision below records what was decided, how it was built, the alternatives considered, the
reason, and the limits that were accepted. Test results are in the two v4 playbook READMEs.

| # | Decision | Playbook |
|---|---|---|
| 1 | TheHive check | `brute_force_response_v4` |
| 2 | Dedup key | `brute_force_response_v4` |
| 3 | VirusTotal completeness | `phishing_triage_v4` |
| 4 | RDAP outcomes | `phishing_triage_v4` |
| 5 | Test plan | both |
| 6 | The risk v4 adds | `brute_force_response_v4` |

## Decision 1: the TheHive check

- **Decision:** continue to approval only on HTTP 201. A duplicate must be status 400, type
  `CreateError`, with the "already exists" message. Everything else is a failure.
- **As built:** `Create_TheHive_Alert` goes to `Approve_Block` on status 201, and to
  `Classify_Response` otherwise. `Classify_Response` joins status, body type and message into one
  line, because Shuffle edges can only AND conditions. It goes to `Duplicate_Alert` when that line
  matches `^400 \| CreateError \| .*already exists`, and to `TheHive_Failed` on the negation.
- **Alternatives:** a lookup to verify the alert exists, automatic retries, a duplicate counter, a
  single-condition split.
- **Reason:** no silent failures, and duplicates stop without a new approval request.
- **Known limits:**
  - Failures are recorded only in Shuffle; nobody is notified.
  - Retries are manual and use the same key.
  - Duplicate counting is deferred to M3.
  - The pattern depends on TheHive's wording. If the wording changes, duplicates land in
    `TheHive_Failed`, which is noisy but never skips the analyst.

## Decision 2: the dedup key

- **Decision:** the key uses the Wazuh alert `timestamp`, which is the moment the rule fired. It
  is cut to a fixed one-hour UTC bucket inside `sourceRef`; `type` and `source` are unchanged.
- **As built:**
  - `custom-shuffle` forwards `timestamp`.
  - `Timestamp_Gate` accepts only the exact shape
    `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}\+0000$`.
  - `Dedup_Bucket` takes the first 13 characters.
  - Key: `wazuh rule <rule_id> from <src_ip> bucket <YYYY-MM-DDTHH>`.
- **Alternatives:** Shuffle's run time, longer buckets, sliding windows, the Wazuh alert ID in the key.
- **Reason:** a manual retry keeps the same key, and the analyst gets another look at a continuing
  attack after an hour.
- **Known limits:**
  - Two alerts can appear around an hour boundary.
  - Approval requests accumulate in a long attack.
  - The bucket ignores the decision. After an approval, the next hour asks again; after a
    denial, nothing new is asked until the next bucket.
  - The time is "rule fired", not "attack started".
  - The gate checks shape only, and a missing and an empty timestamp look the same. Both are
    rejected.
  - The repository and container copies of `custom-shuffle` are synced by hand, and checked by
    hash and an end-to-end run.

## Decision 3: VirusTotal completeness

- **Decision:** completeness is handled in Python, in one place. Shuffle passes only the HTTP
  status and the malicious count of each lookup, never the response body. A missing value stays
  `None`. The same rule applies to the hash lookup and the sender-domain lookup:

  | Outcome | State | Points | Blocks LIKELY_BENIGN? | Analyst reads |
  |---|---|---|---|---|
  | 200 with valid stats | `ANSWERED` | from the real detections (v3 rules) | no | — |
  | 404 | `UNKNOWN` | 0 | yes | check the mail |
  | anything else, or no answer | `LOOKUP_FAILED` | 0 | yes | fix or retry the lookup |

- A 200 whose count can't be read is `LOOKUP_FAILED`.
- PHISHING is still allowed when a check is incomplete. Incompleteness only blocks the benign
  conclusion.
- A mail that would otherwise be benign but has a blocking state gets the verdict
  **`NEEDS_REVIEW`**, with the reason "incomplete evidence". It is not labelled SUSPICIOUS.
- **`NOT_APPLICABLE`** applies to the attachment hash only, and only when the field is the
  explicit marker `none`. It is never inferred from a missing or empty field, or from a failed
  lookup. It does not block LIKELY_BENIGN. The gate accepts exactly two shapes,
  `^([a-f0-9]{64}|none)$`, and only the 64-hex form reaches the hash lookup.
- **Known limits:**
  - The engine-coverage check is deferred for both lookups; any 200 with stats is accepted.
  - The playbook trusts the sender of the payload to say whether an attachment exists. In
    production that sender is the mail gateway's parser.
  - Found in testing: VirusTotal reports too large for Shuffle arrive with no status, so they
    become `LOOKUP_FAILED` (see the phishing README).

## Decision 4: RDAP outcomes

| # | Outcome | State | Age points | Blocks LIKELY_BENIGN? | Reason shown |
|---|---|---|---|---|---|
| 1 | 200 with a registration date | `ANSWERED` | +40 if under 30 days, otherwise 0 | no | — |
| 2 | 200, no registration event | `UNKNOWN` | 0 | yes | registration date missing |
| 3 | 404 from the registry | `NOT_REGISTERED` | +30 | yes, by score | domain not registered |
| 4 | 404 from rdap.org: the TLD has no RDAP | `RDAP_UNAVAILABLE` | 0 | **no** | RDAP unavailable for this TLD |
| 5 | any other HTTP status | `LOOKUP_FAILED` | 0 | yes | RDAP request failed |
| 6 | no answer, or an exception | `LOOKUP_FAILED` | 0 | yes | timeout or connection error |

- The two 404s are told apart by where the answer came from and what it says. Row 4 needs both
  conditions: the final URL's host is `rdap.org`, and the body says "No RDAP service". Any other
  404 falls back to row 3.
- The state and reason are passed to the scoring, not only `age_days`.
- Added on 2026-12-05: a 200 that can't be used is `LOOKUP_FAILED`. The reason says which part
  failed. A body that isn't usable JSON gives "RDAP request failed"; a registration date that
  can't be parsed gives "registration date unreadable" (review note, 2026-12-06).
- **Known limits:**
  - A new malicious domain under a TLD without RDAP gets no age penalty.
  - The 404 detection depends on rdap.org's response. If it changes, that case falls back to
    row 3 (+30). That is noisy and is v3's old behaviour, but it never closes a mail as benign.
  - Row 2 can be permanent: a registry that never publishes registration dates sends all of its
    domains to review.

## Decision 5: the test plan

- Tests are isolated by key, never by cleanup. The v3 "before" runs use test rule IDs; the v4
  runs use distinct timestamps.
- Faults are injected outside the code under test. RDAP is blocked with a hosts entry in the
  Shuffle Tools container, and the block is verified before each run.
- "Restored" means three things: the stored keys match `api-keys.txt`, the workflow's logic
  fingerprint is unchanged, and a real lookup succeeds.
- No more than 4 VirusTotal calls a minute. A baseline is taken before and after. One fault at a
  time.

## Decision 6: the risk v4 adds

v4 requires a valid timestamp. If Wazuh doesn't send one, for example because the script is out
of sync, the alert is rejected before it reaches TheHive. That fails closed for the playbook, but
fails silent for the SOC: there is no alert and no approval request, and the only trace is
`Rejected_Timestamp` in Shuffle. The only guards are the end-to-end test and the hash check of
the script.
