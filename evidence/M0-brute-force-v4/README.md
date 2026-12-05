# M0 brute-force v4: evidence

Each screenshot shows the run panel of one Shuffle execution, captured on 2026-12-06 from the local
Shuffle UI. The runs themselves took place on 2026-12-02 (B2 before), 2026-12-04 and 2026-12-05.
Results and the test table are in [`../../playbooks/brute_force_response_v4.README.md`](../../playbooks/brute_force_response_v4.README.md#verification).

| File | Test | Run | Shows |
|---|---|---|---|
| `B1-v4-new-alert-201-waits-for-approval.png` | B1 | `8597250c` | TheHive 201 → `Approve_Block` waiting (aborted later, never approved) |
| `B2-v3-before-thehive-down-still-reaches-approval.png` | B2 before (v3) | `8916b820` | TheHive stopped, no answer, yet v3 still reaches `Approve_Block` |
| `B2a-v4-dead-thehive-key-401-thehive-failed.png` | B2a | `1bb0db90` | 401 → `Classify_Response` → `TheHive_Failed` with `Status: 401`; no approval |
| `B2b-v4-thehive-down-thehive-failed.png` | B2b | `13b4410a` | TheHive stopped → `TheHive_Failed`, empty status, `ConnectionError` in the exception; no approval |
| `B3-v3-before-run1-201-approval.png` | B3 before (v3) | `445a6db1` | first of five identical alerts: 201 → approval |
| `B3-v3-before-run2-400-still-approval.png` | B3 before (v3) | `3543b6de` | a duplicate (400) still reaches approval |
| `B3-v4-run1-201-approval.png` | B3 | `d3a60c51` | first alert of the burst: 201 → approval |
| `B3-v4-run2-duplicate-no-approval.png` | B3 | `b40b99be` | duplicate: 400 `CreateError` → `Duplicate_Alert`; no approval |
| `B4-v3-before-next-hour-400-still-approval.png` | B4 before (v3) | `e19666dd` | no time in the key: a later alert collides (400) and still reaches approval |
| `B4-v4-hour10-201-approval.png` | B4 | `f16c042c` | bucket `2026-11-05T10` → 201 |
| `B4-v4-hour11-201-approval.png` | B4 | `3a422745` | bucket `2026-11-05T11` → 201, a new alert |
| `B5-v4-garbage-ip-rejected.png` | B5 | `245fbef0` | `not-an-ip` → `Rejected_Input`, no lookups |
| `B5-v4-allowlisted-8888.png` | B5 | `fc5ac1ab` | `8.8.8.8` → `Verdict_Allowlisted`, no lookups |
| `B5-v4-dead-vt-key-enrichment-failed.png` | B5 | `2b0247e1` | VirusTotal 401 → `Enrichment_Failed_VT`, "Do NOT treat as clean" |
| `B6-v4-timestamp-missing-rejected.png` | B6 | `0e52913d` | no timestamp → `Rejected_Timestamp` |
| `B6-v4-timestamp-not-a-time-rejected.png` | B6 | `f04a642e` | `not-a-time` → `Rejected_Timestamp` |
| `B6-v4-timestamp-plus0300-rejected.png` | B6 | `b1b03061` | `+0300` offset → `Rejected_Timestamp` |
| `B6-v4-timestamp-injection-rejected.png` | B6 | `8d4e56b7` | code-like text → `Rejected_Timestamp` |
| `CUTOVER-v4-real-wazuh-alert-allowlisted.png` | Cutover | `8989cbd0` | first real Wazuh alert to v4: real timestamp passes the gate → `Verdict_Allowlisted` |

B2a was not run on v3: a v3 edit would not reach its runs (Shuffle index split). B2's "before"
is the TheHive-stopped run `8916b820`.

**Excluded on purpose:**

- the sidebar, which shows the account name, and the browser address bar
- webhook URLs
- response `headers`, left collapsed, because TheHive's carry a session cookie
- approval links, which carry form tokens; they are collapsed or not shown, because every
  waiting run was aborted
- API keys

Before each screenshot was kept, the panel's text was checked for approval links, tokens, cookies,
header text, webhook IDs, API key values and the account name; any capture with a match would not
have been saved.
