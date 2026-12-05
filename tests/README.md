# tests

Offline tests for the `Risk_Scoring` code of `phishing_triage_v4`. They need no network, no
Shuffle and no API keys.

```
python3 tests/test_phishing_scoring.py          # run the tests
python3 tests/build_shuffle_code.py             # rebuild the code to paste into Shuffle
```

| File | Role |
|---|---|
| `phishing_scoring.py` | the scoring functions: lookup states, RDAP outcomes, `risk_score` |
| `test_phishing_scoring.py` | one test per row of Decisions 3 and 4, the reviewer's cases, and a sweep over every state combination |
| `shuffle_inputs.py` | the only lines that differ in Shuffle: they read the node's input variables |
| `build_shuffle_code.py` | joins the two into `risk_scoring_v4.shuffle.py` |
| `risk_scoring_v4.shuffle.py` | the code pasted into the `Risk_Scoring` node. Generated: edit the sources, then rebuild |

Shuffle runs Python 3.10. Run the tests on that version too before pasting, because
`datetime.fromisoformat` accepts fewer formats there.
