# M0 phishing v4: evidence

Each screenshot shows the run panel of one Shuffle execution, captured 2026-12-05 from the local
Shuffle UI. Results are in `../M0-phishing-v4-acceptance.md`. In each screenshot, the `Risk_Scoring` →
`message` block is expanded to show the verdict, score and lookup states. Every other block is shown as
Shuffle opens it.

| File | Test | Run | Shows |
|---|---|---|---|
| `P1-v3-before-offline-dead-key-benign.txt` | P1 before (v3) | offline | v3 code with dead-key inputs → LIKELY_BENIGN, `reasons=[]` |
| `P1-v4-dead-key-needs-review.png` | P1 | `54d5b20f` | both lookups 401 → LOOKUP_FAILED → NEEDS_REVIEW, both failures named |
| `P2-v3-before-unknown-hash-benign.png` | P2 before (v3) | `bc080dd7` | VT 404 on the hash → LIKELY_BENIGN, `Reasons: []` |
| `P2-v4-unknown-hash-needs-review.png` | P2 | `a48e88bf` | same 404 → UNKNOWN → NEEDS_REVIEW, "unknown to VirusTotal" |
| `P3-v4-unregistered-domain-suspicious.png` | P3 | `a32ea03f` | NOT_REGISTERED +30 → SUSPICIOUS |
| `P4-v3-before-rdap-blocked-phishing-70.png` | P4 before (v3) | `fcca321c` | RDAP connection error scored +30 → PHISHING 70; VT domain 404 |
| `P4-v4-typosquat-rdap-blocked-suspicious-40.png` | P4 | `1e1168ce` | RDAP LOOKUP_FAILED, no age points → SUSPICIOUS 40; VT domain 200 (see report, section 4) |
| `P5-v4-clean-domain-rdap-blocked-needs-review.png` | P5 | `9d99aebb` | clean old domain, RDAP failed → NEEDS_REVIEW |
| `P6a-v4-killshot-phishing-70.png` | P6 | `aa585a61` | kill-shot → PHISHING 70 |
| `P6b-v4-eicar-phishing-170.png` | P6 | `1606eaca` | EICAR 65 engines → PHISHING 170 |
| `P6c-v4-github-benign.png` | P6 | `630c7d36` | GitHub newsletter → LIKELY_BENIGN |
| `P7-v4-google-de-rdap-unavailable-benign.png` | P7 | `a9969635` | RDAP_UNAVAILABLE, reason printed, no age points → LIKELY_BENIGN |
| `P8-v4-no-attachment-benign.png` | P8 | `93ac2b1d` | `none` → NOT_APPLICABLE → LIKELY_BENIGN, "no attachment declared" |
| `P8-v4-no-attachment-skipped-nodes.png` | P8 | `93ac2b1d` | same run with skipped actions shown: `VT_Attachment_Hash` skipped, `Evidence_Summary` still ran |
| `P9a-v4-field-missing-rejected.png` | P9 | `deeb9916` | attachment field missing → `Rejected_Hash`, no lookups |
| `P9b-v4-field-empty-rejected.png` | P9 | `fa702e85` | attachment field empty → `Rejected_Hash`, no lookups |

**Excluded on purpose:** the sidebar (it shows the account name), the browser address bar, webhook
URLs, response `headers` (left collapsed), approval links, cookies and API keys. The text of every panel
was scanned for the API key values, the Shuffle API key, webhook IDs, approval tokens, cookies, bearer
tokens and JWT-style strings before the screenshots were kept.
