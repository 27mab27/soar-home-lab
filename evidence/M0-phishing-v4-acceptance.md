# M0: Phishing v4 acceptance report

**Workflow:** `phishing_triage_v4`, built as a Duplicate of `phishing_triage_v3`; v3 was never re-saved.
**Test window:** 2026-12-05, 16:41–17:10 UTC, Shuffle on the local lab.
**Result:** all **12 v4 runs passed**, covering P1–P9 (P6 is three mails, P9 two variants). The 3 "before" runs (2 live on v3, 1 offline) reproduced the v3 faults. Every verdict matched the prediction written before the run. The only miss was one VirusTotal state in P4, which did not change the verdict; see section 4.

Who did what: the user asked Claude Code to write the scoring code, the offline tests and this report. The user reviewed them, made the design decisions, built the workflow in Shuffle by hand, and wrote a prediction before each test group. Claude Code sent the test payloads and collected the results.

## 1. What was tested

| | |
|---|---|
| Scoring code | `tests/phishing_scoring.py`, pasted into `Risk_Scoring` through `tests/build_shuffle_code.py`. The code saved in Shuffle is identical, line for line, to `tests/risk_scoring_v4.shuffle.py`: the tested module plus the input lines. |
| Offline tests | `tests/test_phishing_scoring.py`: 34/34 passed for the acceptance runs; **35/35** after the review notes (section 8). Both on Python 3.11 (Mac) and on **Python 3.10.22 inside the Shuffle Tools container** (Shuffle's runtime). |
| Mutation check | The code was broken 19 ways on purpose: 18 breaks were caught, and the 19th turned out to change no behaviour. A version of it that does change behaviour was caught. |
| Gate | Attachment must match `^([a-f0-9]{64}\|none)$`. `Rejected_Hash` uses the negation. Only the 64-hex form reaches `VT_Attachment_Hash`. |
| Verdicts | PHISHING (score ≥ 60), SUSPICIOUS (≥ 30), **NEEDS_REVIEW** (< 30 with an UNKNOWN or LOOKUP_FAILED check), LIKELY_BENIGN (< 30 and every check complete). |

## 2. Acceptance results (v4)

Each "Run" entry is the first 8 characters of the Shuffle execution ID; full IDs are in section 7.

| Test | Setup | Run | Ended at | Verdict | Score | States (hash / domain VT / RDAP) | Pass condition | Result |
|---|---|---|---|---|---|---|---|---|
| P1 | GitHub mail, dead VT key in **both** lookups | `54d5b20f` | `Verdict_review` | NEEDS_REVIEW | 0 | LOOKUP_FAILED (401) / LOOKUP_FAILED (401) / ANSWERED | not LIKELY_BENIGN; both failures named | **PASS** |
| P2 | Valid SHA-256 VirusTotal has never seen | `a48e88bf` | `Verdict_review` | NEEDS_REVIEW | 0 | UNKNOWN (404) / ANSWERED / ANSWERED | not LIKELY_BENIGN; "unknown to VirusTotal" reason | **PASS** |
| P3 | Unregistered sender domain `m0-unreg-29ef7e7398.com` | `a32ea03f` | `Verdict_review` | SUSPICIOUS | 30 | NOT_APPLICABLE / UNKNOWN (404) / NOT_REGISTERED | +30 with "domain not registered" | **PASS** |
| P4 | Typosquat `paypa1-81587e49.com`, RDAP blocked | `1e1168ce` | `Verdict_review` | SUSPICIOUS | 40 | NOT_APPLICABLE / ANSWERED* / LOOKUP_FAILED | 40, not PHISHING, not LIKELY_BENIGN | **PASS** |
| P5 | Clean old domain `github.com`, RDAP blocked | `9d99aebb` | `Verdict_review` | NEEDS_REVIEW | 0 | NOT_APPLICABLE / ANSWERED / LOOKUP_FAILED | not LIKELY_BENIGN; no age points | **PASS** |
| P6a | Kill-shot (link-only, `micros0ft-support.xyz`) | `aa585a61` | `Verdict_phishing` | PHISHING | 70 | NOT_APPLICABLE / ANSWERED / NOT_REGISTERED | same verdict as v3 | **PASS** |
| P6b | EICAR attachment, same sender | `1606eaca` | `Verdict_phishing` | PHISHING | 170 | ANSWERED (65 engines) / ANSWERED / NOT_REGISTERED | PHISHING | **PASS** |
| P6c | GitHub newsletter | `630c7d36` | `Verdict_benign` | LIKELY_BENIGN | 0 | NOT_APPLICABLE / ANSWERED / ANSWERED | LIKELY_BENIGN | **PASS** |
| P7 | `google.de` (TLD with no RDAP) | `a9969635` | `Verdict_benign` | LIKELY_BENIGN | 0 | NOT_APPLICABLE / ANSWERED / RDAP_UNAVAILABLE | no "not registered", no age points, "RDAP unavailable" reason | **PASS** |
| P8 | Attachment declared `none`, rest clean | `93ac2b1d` | `Verdict_benign` | LIKELY_BENIGN | 0 | NOT_APPLICABLE / ANSWERED / ANSWERED | hash node skipped; `Evidence_Summary` still ran; reason "no attachment declared" | **PASS** |
| P9a | `attachment_sha256` field missing | `deeb9916` | `Rejected_Hash` | — | — | no lookups ran | rejected at gate, never NOT_APPLICABLE | **PASS** |
| P9b | `attachment_sha256` = `""` | `fa702e85` | `Rejected_Hash` | — | — | no lookups ran | rejected at gate, never NOT_APPLICABLE | **PASS** |

\* Predicted UNKNOWN; see section 4.

**What the review node printed for P1 and P5:**
```
P1  REVIEW: NEEDS_REVIEW (score 0)
    Reasons: ["incomplete evidence", "attachment VirusTotal lookup failed - fix or retry the lookup", "sender domain VirusTotal lookup failed - fix or retry the lookup"]
P5  REVIEW: NEEDS_REVIEW (score 0)
    Reasons: ["incomplete evidence", "no attachment declared", "timeout or connection error"]
```

## 3. "Before" runs on v3: the faults reproduced

| Test | Run | v3 result | v4 result | Fault shown |
|---|---|---|---|---|
| P1-v3 | offline† | LIKELY_BENIGN, 0, `reasons=[]` | NEEDS_REVIEW, 0 | dead key read as "0 engines" |
| P2-v3 | `bc080dd7` | LIKELY_BENIGN, 0, `reasons=[]` | NEEDS_REVIEW, 0 | VT 404 read as "0 engines" |
| P4-v3 | `fcca321c` | **PHISHING, 70** ("domain unregistered or age unknown" +30) | SUSPICIOUS, 40 | RDAP connection failure scored as evidence |

† P1-v3 could not be run live, because a v3 edit would not reach its runs (Shuffle index split). Instead, v3's original `Risk_Scoring` code was read from the database unchanged and run on Shuffle's Python 3.10 with the values a dead key produces: status 401 and no count. Only RDAP was stubbed, with an old-domain answer. Both ways Shuffle can fill a missing count (empty, or the literal variable text) gave LIKELY_BENIGN.

## 4. Surprise: a VirusTotal lookup changed the state for the next test (P4)

P4-v3 and P4 used the same fresh domain, one minute apart:

| Run | Started (UTC) | VT domain lookup |
|---|---|---|
| P4-v3 `fcca321c` | 17:07:14 | **404** `NotFoundError: Domain "paypa1-81587e49.com" not found` |
| P4 `1e1168ce` | 17:08:30 | **200**: `last_analysis_date` 17:07:18 UTC, malicious 0 / undetected 92 |

VirusTotal ran its first analysis of the domain 4 seconds after the v3 lookup. **A lookup of an unknown domain can create the record**, so UNKNOWN is not stable across runs. The verdict was unaffected: 40 either way, because an answered 0 and an UNKNOWN both add no points. The test was still not isolated, though: running the v3 "before" first changed the input to the v4 test. Next time, give each run its own fresh domain: isolate by key.

## 5. Other findings from this step

- **Skipped parent (reviewer's condition 2):** `Evidence_Summary` runs when `VT_Attachment_Hash` is skipped by an edge condition. P8, P3, P4, P5, P6a, P6c and P7 all show `VT_Attachment_Hash SKIPPED` followed by `Evidence_Summary SUCCESS`. The run does not stall.
- **Shuffle result-size limit:** when a VirusTotal report is too large, Shuffle replaces the whole result with `"Result too large to handle"`, so there is no `status` and no count. The empty-file hash report (38 KB) hits this; EICAR (22 KB) passed through (P6b). In v3, the no-attachment mails therefore got their 0 from `default=0`, not from VirusTotal; P4-v3 shows it again. v4 treats a missing status as LOOKUP_FAILED.
- **No-attachment marker:** P6a, P6c, P3, P4, P5, P7 and P8 send `none`. The empty-file hash is now treated as a real attachment.

## 6. Known limits

1. **Large VirusTotal reports fail in Shuffle.** Reports over Shuffle's size limit (somewhere between 22 KB and 38 KB) arrive with no status and are treated as failed lookups, so they go to review. Many real malware reports are larger than EICAR's, so the attachment signal can be missing exactly where it matters most.
2. The playbook trusts whoever sends the payload to say truthfully whether an attachment exists (in production, the mail gateway's parser).
3. A new malicious domain under a TLD without RDAP gets no age penalty.
4. The 404 detection depends on rdap.org's response. If it changes, that case falls back to "not registered" (+30): noisy, never benign.
5. A registry that never publishes registration dates sends all of its domains to review.
6. Engine-coverage check deferred: any VirusTotal 200 with stats is accepted.
7. Python 3.10 in Shuffle cannot parse RDAP dates such as `…21.1Z` or `+0000`. Those dates become LOOKUP_FAILED ("registration date unreadable" since the review notes), which means review.
8. VirusTotal UNKNOWN can change after the first lookup (section 4).
9. Shuffle index split: workflows saved before the 2026-12-02 rollover can keep serving an old copy. v4 was created after the rollover and exists as a single copy; edits were confirmed with real runs.

## 7. Test conditions and hygiene

- **RDAP block (P4-v3, P4, P5):** `127.0.0.1 rdap.org` was added to `/etc/hosts` inside the Shuffle Tools container at 17:05 UTC. A check from inside the container right before each run showed the connection refused, and each run's `domain_age` records `HTTPSConnectionPool(host='rdap.org', port=443): Max retries exceeded`. The entry was removed at 17:10 UTC; the hosts file is identical to the copy saved before the test, and RDAP answers 200 again. The code under test was not changed.
- **Dead key (P1):** both VirusTotal keys were set to `m0-dead-key` and restored afterwards. A key check before the run showed both keys not matching (NO) and the logic fingerprint unchanged; after the restore both matched again, with the logic fingerprint unchanged. Key values were never printed.
- **Fresh inputs:** P2's hash and the P3 and P4 domains were generated at random for this session.
- **VirusTotal usage:** 17 calls by the test runs, with at least 60 s between runs, plus 2 direct lookups to measure report sizes (empty-file hash and EICAR).
- **Excluded from evidence:** webhook URLs, response headers (on the brute-force side they carry a TheHive session cookie), approval links, and API keys.
- **Screenshots:** `evidence/M0-phishing-v4/` has one run-panel screenshot per run, plus the skipped-node view for P8 and the P1-v3 offline output; its `README.md` indexes them. Each panel's text was scanned for secrets before the screenshot was kept.

**Full run IDs**

| Test | Execution ID |
|---|---|
| P1 | `54d5b20f-92f7-4e8d-9681-c7d818522cd3` |
| P2 | `a48e88bf-2758-463b-b685-4adcbb54494e` |
| P2-v3 | `bc080dd7-ed96-4664-86b9-0a8a5dc9f483` |
| P3 | `a32ea03f-d3bf-4684-8edb-8df972788d10` |
| P4 | `1e1168ce-5a42-41e9-8506-e9d2500200a3` |
| P4-v3 | `fcca321c-f01d-4714-bb0f-bbad27ebbb5a` |
| P5 | `9d99aebb-2cb2-403c-99db-365a6801ab07` |
| P6a | `aa585a61-a831-47b7-ab45-12b42b2d9b02` |
| P6b | `1606eaca-50ad-483a-bcf2-961543f3fdb7` |
| P6c | `630c7d36-1bce-4701-8d1f-64420ea62362` |
| P7 | `a9969635-055c-4edf-b57e-80047f747eb9` |
| P8 | `93ac2b1d-7066-4da8-864f-f405172ba46a` |
| P9a | `deeb9916-2a01-4e40-9bfa-92bd293ffdcc` |
| P9b | `fa702e85-f25f-4d67-b68e-5171ddb026b7` |

## 8. After review (2026-12-06)

The reviewer accepted the results above and left four notes. All four are applied:

1. **The large-report limit goes first** in the limits lists, in the phishing README and the main
   README.
2. **Misleading reason text.** A registration date that can't be parsed now reads "registration
   date unreadable" instead of "RDAP request failed". The state is still `LOOKUP_FAILED`, so the
   verdict is unchanged. A new offline test covers it (35 tests).
3. **The blocking rule exists in two places:** the `BLOCKING` set and the branches in
   `risk_score`. This is now documented at both places in the code and in the limits list; the
   sweep test checks that they agree.
4. **No `$` in comments of the pasted code**, because Shuffle substitutes variables there too.

The new code was pasted into `Risk_Scoring` and saved. The saved code matches
`tests/risk_scoring_v4.shuffle.py` exactly, and the gate edges and keys were unchanged. A real run
confirmed it: the GitHub regression mail, run `c5755e09-…`, ended at LIKELY_BENIGN with the hash
lookup skipped and RDAP answered, as in P6c. `playbooks/phishing_triage_v4.json` was exported again
after this change.
