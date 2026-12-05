# phishing_triage_v4

Automated triage for a reported email. The playbook validates the report, checks the sender domain
and the attachment on VirusTotal and the domain's age through RDAP, and scores the email in Python.
Every check reports **whether it got an answer**, not only a number. A clean verdict is given only
when every check answered.

It replaces `phishing_triage_v3`, which is kept unchanged as the "before". Design reasoning:
[`docs/m0-design-note.md`](../docs/m0-design-note.md), Decisions 3 and 4. Acceptance report:
[`evidence/M0-phishing-v4-acceptance.md`](../evidence/M0-phishing-v4-acceptance.md).

`phishing_triage_v4.json` is the Shuffle export, scrubbed with `tools/scrub_workflow.py`. Its
`Risk_Scoring` code is identical to [`tests/risk_scoring_v4.shuffle.py`](../tests/risk_scoring_v4.shuffle.py),
which is built from the tested module.

## Trigger

A webhook carrying a reported email. There is no mail gateway in the lab, so reports are posted
directly.

```json
{"from": "newsletter@github.com", "sender_domain": "github.com",
 "subject": "Your weekly digest", "body": "See what is trending this week at https://github.com/trending",
 "attachment_sha256": "none"}
```

`attachment_sha256` is either a SHA-256 in lowercase hex, or the literal **`none`** for a mail with
no attachment. v3 used the empty-file hash for "no attachment"; v4 treats that hash as a real
attachment.

## Decision flow

```
Webhook ─► Receive_report ─┬─ sender_domain fails ^[a-z0-9.-]+$ ────────────► Rejected_Domain
                           ├─ attachment fails ^([a-f0-9]{64}|none)$ ────────► Rejected_Hash
                           └─ valid ─┬─► Extract_IOCs
                                     ├─► VT_Sender_Domain
                                     └─► VT_Attachment_Hash   (only for ^[a-f0-9]{64}$, skipped for none)
                                              │
                          Evidence_Summary ◄──┘   (runs even when the hash lookup is skipped)
                                  │
                          Risk_Scoring   (Python: states → score → verdict)
            ┌─────────────┬───────┴──────────┬──────────────────────────────┐
     PHISHING        LIKELY_BENIGN     SUSPICIOUS or NEEDS_REVIEW         Python failed
  Verdict_phishing   Verdict_benign    Verdict_review                Verdict_scoring_failed
```

`Verdict_review` prints the verdict, the score and every reason, for example:
`REVIEW: NEEDS_REVIEW (score 0)` / `Reasons: ["incomplete evidence", "timeout or connection error"]`.

## Scoring

Shuffle passes only each lookup's HTTP status and malicious count into the code, never the response
body. Missing values stay `None`.

| Check | States |
|---|---|
| Attachment hash (VirusTotal) | `ANSWERED`, `UNKNOWN` (404), `LOOKUP_FAILED`, `NOT_APPLICABLE` (field is `none`) |
| Sender domain (VirusTotal) | `ANSWERED`, `UNKNOWN` (404), `LOOKUP_FAILED` |
| Domain age (RDAP) | `ANSWERED`, `UNKNOWN`, `NOT_REGISTERED`, `RDAP_UNAVAILABLE`, `LOOKUP_FAILED` |

Points come only from answered evidence:

| Evidence | Points |
|---|---|
| Hash flagged by ≥ 3 engines | +100 |
| Domain flagged by ≥ 3 engines | +60 |
| Typosquat of a known brand | +40 |
| Domain registered under 30 days ago | +40 |
| Domain not registered | +30 |

| Verdict | When |
|---|---|
| PHISHING | score ≥ 60, whether or not every check answered |
| SUSPICIOUS | score ≥ 30 |
| NEEDS_REVIEW | score < 30, and a check is `UNKNOWN` or `LOOKUP_FAILED` |
| LIKELY_BENIGN | score < 30, and every check answered (`NOT_APPLICABLE` and `RDAP_UNAVAILABLE` count as answered) |

## Failure modes

| Failure | Behaviour | Tested |
|---|---|---|
| VirusTotal key dead (401) | both lookups `LOOKUP_FAILED` → NEEDS_REVIEW, both named | P1 |
| Hash unknown to VirusTotal (404) | `UNKNOWN` → NEEDS_REVIEW, "check the mail" | P2 |
| VirusTotal report too large for Shuffle | no status arrives → `LOOKUP_FAILED` → review | seen in v3 runs; offline test |
| Domain not registered | +30 → SUSPICIOUS | P3 |
| RDAP down or blocked | `LOOKUP_FAILED`, no age points → SUSPICIOUS with a typosquat (P4), NEEDS_REVIEW without one (P5) | P4, P5 |
| TLD with no RDAP (`.de`, `.sa`, …) | `RDAP_UNAVAILABLE`, no points, can still be LIKELY_BENIGN | P7 |
| Registry gives no registration date | `UNKNOWN` → review | offline test |
| Registration date unreadable | `LOOKUP_FAILED`, "registration date unreadable" → review | offline test |
| Attachment field missing or empty | `Rejected_Hash`; no lookups | P9 |
| `"""` or other code in the sender domain | `Rejected_Domain`; the scoring code never runs | v3 (ch10-01) |
| Python fails | `Verdict_scoring_failed` | v3 |

## Known limits

1. **Large VirusTotal reports fail in Shuffle.** Shuffle replaces any result over its size limit
   with `"Result too large to handle"`, so no status arrives and the check becomes `LOOKUP_FAILED`.
   The limit lies between 22 KB (EICAR's report passed) and 38 KB (the empty-file hash's failed).
   Many real malware reports are larger than EICAR's, so **the attachment signal can be missing
   exactly where it matters most**. Those mails go to review rather than being closed, but they
   don't get the +100.
2. The playbook trusts the payload's sender to say truthfully whether an attachment exists. In
   production, that sender is the mail gateway's parser.
3. A new malicious domain under a TLD without RDAP gets no age penalty.
4. The 404 detection depends on rdap.org's response. If it changes, that case falls back to "not
   registered" (+30): noisy, never benign.
5. A registry that never publishes registration dates sends all of its domains to review.
6. The engine-coverage check is deferred: any VirusTotal 200 with stats is accepted.
7. Shuffle runs Python 3.10, which can't parse some RDAP date formats (`…21.1Z`, `+0000`). Those
   become "registration date unreadable" → review.
8. A VirusTotal `UNKNOWN` can change after the first lookup. Looking up an unknown domain made
   VirusTotal analyse it within seconds (acceptance report, section 4).
9. **The blocking rule exists in two places:** the `BLOCKING` set that the tests use, and the
   branches inside `risk_score`. A sweep test checks that they agree on every state combination,
   but a change must be made in both.
10. Carried over from v3:
    - The typosquat check can be bypassed by subdomain (`microsoft.login-verify.xyz`).
    - The input gate is case-sensitive.
11. Shuffle index split: workflows saved before the 2026-12-02 index rollover can keep serving an
    old copy. v4 exists as a single copy, and every edit was confirmed with a real run.

## Verification

**Offline:** [`tests/test_phishing_scoring.py`](../tests/test_phishing_scoring.py), 35 tests. They
pass on Python 3.11 and on Python 3.10 inside the Shuffle Tools container. The code was broken 19
ways on purpose to check that the tests catch it.

**Live,** on 2026-12-05. Screenshots: [`evidence/M0-phishing-v4/`](../evidence/M0-phishing-v4/README.md).

| Test | Setup | v3 before | v4 result |
|---|---|---|---|
| P1 | Dead VirusTotal key, both lookups | offline: LIKELY_BENIGN, `reasons=[]` | `54d5b20f`: NEEDS_REVIEW 0, both lookups `LOOKUP_FAILED` |
| P2 | Hash VirusTotal has never seen | `bc080dd7`: LIKELY_BENIGN, `reasons=[]` | `a48e88bf`: NEEDS_REVIEW 0, "attachment unknown to VirusTotal" |
| P3 | Unregistered sender domain | — | `a32ea03f`: SUSPICIOUS 30 |
| P4 | Typosquat, RDAP blocked | `fcca321c`: **PHISHING 70** (failure scored +30) | `1e1168ce`: SUSPICIOUS 40, no age points |
| P5 | Clean old domain, RDAP blocked | — | `9d99aebb`: NEEDS_REVIEW 0 |
| P6 | Kill-shot / EICAR / GitHub | — | `aa585a61` PHISHING 70; `1606eaca` PHISHING 170; `630c7d36` LIKELY_BENIGN 0 |
| P7 | `google.de` | — | `a9969635`: LIKELY_BENIGN, "RDAP unavailable for this TLD" |
| P8 | Attachment `none` | — | `93ac2b1d`: LIKELY_BENIGN, hash lookup skipped, `Evidence_Summary` ran |
| P9 | Attachment field missing / empty | — | `deeb9916`, `fa702e85`: `Rejected_Hash` |

## Changelog

| Date | Change |
|---|---|
| 2026-12-05 | v4 created as a copy of v3. The gate accepts `none`, and only a real hash reaches the hash lookup. |
| 2026-12-05 | `Risk_Scoring` rewritten from the tested module: lookup states, `NEEDS_REVIEW`, `NOT_APPLICABLE`, six RDAP outcomes. `Verdict_review` prints the verdict and reasons. |
| 2026-12-05 | Acceptance tests P1–P9 passed. |
| 2026-12-06 | Review notes: an unparseable registration date now reads "registration date unreadable"; the two places of the blocking rule are documented; no `$` in comments of the pasted code (Shuffle substitutes it there too). Code re-pasted; confirmed with a real run (`c5755e09`, GitHub regression → LIKELY_BENIGN) and re-exported. |

## Files

| File | Contents |
|---|---|
| `phishing_triage_v4.json` | Shuffle export, scrubbed |
| `phishing_triage_v4.README.md` | this document |
| `../tests/phishing_scoring.py` | the scoring functions |
| `../tests/test_phishing_scoring.py` | offline tests |
| `../tests/shuffle_inputs.py` | the input lines that read Shuffle's variables |
| `../tests/build_shuffle_code.py` | joins the two into `risk_scoring_v4.shuffle.py`, the code pasted into `Risk_Scoring` |
