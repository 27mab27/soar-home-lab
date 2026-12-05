"""Offline tests for phishing_scoring.py. No network, no Shuffle.

Run:  python3 tests/test_phishing_scoring.py
Each test names the table row it checks (D3 = Decision 3, D4 = Decision 4, RV = reviewer).
"""
import itertools
import os
import sys
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from phishing_scoring import (BLOCKING, as_int, classify_rdap, domain_age_days,  # noqa: E402
                              hash_result, risk_score, typosquat_check, vt_result)

EICAR = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
EMPTY_FILE = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

NOW = datetime(2026, 12, 5, 12, 0, tzinfo=timezone.utc)
RDAP_ORG = "https://rdap.org/domain/google.de"
VERISIGN = "https://rdap.verisign.com/com/v1/domain/m0-unregistered-7f3a9c.com"
NO_SERVICE = '{"errorCode":404,"title":"No RDAP service is available for this resource"}'


def reg_body(days_ago):
    date = (NOW - timedelta(days=days_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return '{"events":[{"eventAction":"registration","eventDate":"%s"}]}' % date


# Shorthand inputs for risk_score
CLEAN_VT = ("ANSWERED", 0)
NO_TYPO = {"is_typosquat": False, "impersonating": []}
TYPO = {"is_typosquat": True, "impersonating": ["paypal"]}
OLD = classify_rdap(200, VERISIGN, reg_body(7000), now=NOW)          # ~19 years, like github.com
RDAP_FAILED = classify_rdap(503, RDAP_ORG, "", now=NOW)


class FakeResponse:
    def __init__(self, status_code, url, text):
        self.status_code, self.url, self.text = status_code, url, text


def fake_get(response=None, error=None):
    def get(url, timeout):
        if error:
            raise error
        return response
    return get


TESTS = []


def test(fn):
    TESTS.append(fn)
    return fn


# ---------- as_int ----------

@test
def as_int_keeps_missing_missing():
    assert as_int("7") == 7 and as_int(" 0 ") == 0
    for missing in ("", None, "abc", "$vt_attachment_hash.status", "None"):
        assert as_int(missing) is None, missing


# ---------- Decision 3: VirusTotal (same rule for hash and domain) ----------

@test
def D3_row1_200_with_stats_is_ANSWERED():
    assert vt_result("200", "5") == ("ANSWERED", 5)
    assert vt_result(200, 0) == ("ANSWERED", 0)


@test
def D3_row2_404_is_UNKNOWN():
    assert vt_result("404", "") == ("UNKNOWN", None)


@test
def D3_row3_other_status_is_LOOKUP_FAILED():
    for status in ("401", "429", "500", "503"):
        assert vt_result(status, "") == ("LOOKUP_FAILED", None), status


@test
def D3_row3_no_answer_is_LOOKUP_FAILED():
    for status in ("", None, "$vt_sender_domain.status"):  # Shuffle leaves "" when there is no response
        assert vt_result(status, "") == ("LOOKUP_FAILED", None), status


@test
def D3_200_with_unreadable_count_is_LOOKUP_FAILED():
    for count in ("", None, "abc"):
        assert vt_result("200", count) == ("LOOKUP_FAILED", None), count


@test
def D3_points_only_from_real_detections_v3_thresholds():
    assert risk_score(("ANSWERED", 2), CLEAN_VT, NO_TYPO, OLD)["risk_score"] == 0      # below 3 engines
    assert risk_score(("ANSWERED", 3), CLEAN_VT, NO_TYPO, OLD)["risk_score"] == 100
    assert risk_score(CLEAN_VT, ("ANSWERED", 3), NO_TYPO, OLD)["risk_score"] == 60


@test
def D3_UNKNOWN_and_LOOKUP_FAILED_add_no_points():
    for state in (("UNKNOWN", None), ("LOOKUP_FAILED", None)):
        assert risk_score(state, state, NO_TYPO, OLD)["risk_score"] == 0, state


@test
def D3_blocking_state_on_benign_mail_gives_NEEDS_REVIEW_not_SUSPICIOUS():
    for hash_vt, domain_vt in [(("UNKNOWN", None), CLEAN_VT), (("LOOKUP_FAILED", None), CLEAN_VT),
                               (CLEAN_VT, ("UNKNOWN", None)), (CLEAN_VT, ("LOOKUP_FAILED", None))]:
        r = risk_score(hash_vt, domain_vt, NO_TYPO, OLD)
        assert r["verdict"] == "NEEDS_REVIEW", (hash_vt, domain_vt, r)
        assert r["reasons"][0] == "incomplete evidence", r
        assert len(r["incomplete"]) == 1, r


@test
def D3_analyst_text_says_check_mail_vs_fix_lookup():
    unknown = risk_score(("UNKNOWN", None), CLEAN_VT, NO_TYPO, OLD)["incomplete"][0]
    failed = risk_score(("LOOKUP_FAILED", None), CLEAN_VT, NO_TYPO, OLD)["incomplete"][0]
    assert "check the mail" in unknown and "fix or retry" in failed, (unknown, failed)


@test
def D3_PHISHING_still_allowed_when_incomplete():
    r = risk_score(("ANSWERED", 40), ("LOOKUP_FAILED", None), NO_TYPO, OLD)
    assert r["verdict"] == "PHISHING" and r["incomplete"], r


# ---------- Decision 4: RDAP ----------

@test
def D4_row1_registered_10_days_ago_is_ANSWERED_plus_40():
    age = classify_rdap(200, VERISIGN, reg_body(10), now=NOW)
    assert age["state"] == "ANSWERED" and age["age_days"] == 10, age
    r = risk_score(CLEAN_VT, CLEAN_VT, NO_TYPO, age)
    assert r["risk_score"] == 40 and r["verdict"] == "SUSPICIOUS", r


@test
def D4_row1_old_domain_is_ANSWERED_zero_points():
    assert OLD["state"] == "ANSWERED" and OLD["age_days"] == 7000, OLD
    assert risk_score(CLEAN_VT, CLEAN_VT, NO_TYPO, OLD)["risk_score"] == 0


@test
def D4_row1_boundary_29_days_scores_30_days_does_not():
    assert risk_score(CLEAN_VT, CLEAN_VT, NO_TYPO, classify_rdap(200, VERISIGN, reg_body(29), now=NOW))["risk_score"] == 40
    assert risk_score(CLEAN_VT, CLEAN_VT, NO_TYPO, classify_rdap(200, VERISIGN, reg_body(30), now=NOW))["risk_score"] == 0


@test
def D4_row2_200_without_registration_event_is_UNKNOWN_and_blocks():
    age = classify_rdap(200, VERISIGN, '{"events":[{"eventAction":"last changed","eventDate":"2020-01-01T00:00:00Z"}]}', now=NOW)
    assert age["state"] == "UNKNOWN" and age["reason"] == "registration date missing", age
    r = risk_score(CLEAN_VT, CLEAN_VT, NO_TYPO, age)
    assert r["risk_score"] == 0 and r["verdict"] == "NEEDS_REVIEW", r
    assert "registration date missing" in r["reasons"], r


@test
def D4_row3_404_from_registry_is_NOT_REGISTERED_plus_30():
    age = classify_rdap(404, VERISIGN, "", now=NOW)                       # Verisign: empty body
    assert age["state"] == "NOT_REGISTERED", age
    r = risk_score(CLEAN_VT, CLEAN_VT, NO_TYPO, age)
    assert r["risk_score"] == 30 and r["verdict"] == "SUSPICIOUS", r      # "blocks by score"
    assert "domain not registered" in r["reasons"], r


@test
def D4_row3_fallback_unrecognised_404_counts_as_not_registered():
    # from rdap.org but a different message (rdap.org changed its wording)
    assert classify_rdap(404, RDAP_ORG, '{"title":"Something new"}', now=NOW)["state"] == "NOT_REGISTERED"
    # the right message, but from a registry rather than rdap.org
    assert classify_rdap(404, VERISIGN, NO_SERVICE, now=NOW)["state"] == "NOT_REGISTERED"
    # no URL known at all
    assert classify_rdap(404, None, NO_SERVICE, now=NOW)["state"] == "NOT_REGISTERED"


@test
def D4_row4_rdap_org_no_service_is_RDAP_UNAVAILABLE_and_allows_benign():   # also the P7 pass condition
    age = classify_rdap(404, RDAP_ORG, NO_SERVICE, now=NOW)
    assert age["state"] == "RDAP_UNAVAILABLE", age
    r = risk_score(CLEAN_VT, CLEAN_VT, NO_TYPO, age)
    assert r["risk_score"] == 0 and r["verdict"] == "LIKELY_BENIGN", r
    assert "RDAP unavailable for this TLD" in r["reasons"], r
    assert not any("not registered" in x for x in r["reasons"]), r


@test
def D4_row5_other_http_status_is_LOOKUP_FAILED_and_blocks():
    for status in (400, 429, 500, 503):
        age = classify_rdap(status, RDAP_ORG, "", now=NOW)
        assert age["state"] == "LOOKUP_FAILED" and age["reason"] == "RDAP request failed", age
        r = risk_score(CLEAN_VT, CLEAN_VT, NO_TYPO, age)
        assert r["risk_score"] == 0 and r["verdict"] == "NEEDS_REVIEW", r


@test
def D4_row6_exception_is_LOOKUP_FAILED_and_blocks():
    age = domain_age_days("example.com", get=fake_get(error=TimeoutError("read timed out")))
    assert age["state"] == "LOOKUP_FAILED" and age["reason"] == "timeout or connection error", age
    r = risk_score(CLEAN_VT, CLEAN_VT, NO_TYPO, age)
    assert r["risk_score"] == 0 and r["verdict"] == "NEEDS_REVIEW", r


@test
def D4_decided_unusable_200_is_LOOKUP_FAILED():
    for body in ("<html>oops</html>", "", "[]", '{"events":"oops"}'):
        age = classify_rdap(200, VERISIGN, body, now=NOW)
        assert age["state"] == "LOOKUP_FAILED" and age["reason"] == "RDAP request failed", (body, age)


@test
def D4_review_note_2_unparseable_date_says_unreadable_not_request_failed():
    for date in ("not-a-date", "2019-05-14", "", None):   # "2019-05-14" has no timezone, so it can't be compared
        body = '{"events":[{"eventAction":"registration","eventDate":%s}]}' % ("null" if date is None else '"%s"' % date)
        age = classify_rdap(200, VERISIGN, body, now=NOW)
        assert age["state"] == "LOOKUP_FAILED" and age["reason"] == "registration date unreadable", (date, age)
        r = risk_score(CLEAN_VT, CLEAN_VT, NO_TYPO, age)
        assert r["verdict"] == "NEEDS_REVIEW" and "registration date unreadable" in r["reasons"], r


@test
def D4_domain_age_days_uses_the_url_that_finally_answered():
    # rdap.org redirected to the registry; the 404 must be read as the registry's
    via_registry = domain_age_days("x.com", get=fake_get(FakeResponse(404, VERISIGN, NO_SERVICE)))
    via_rdap_org = domain_age_days("google.de", get=fake_get(FakeResponse(404, RDAP_ORG, NO_SERVICE)))
    assert via_registry["state"] == "NOT_REGISTERED" and via_rdap_org["state"] == "RDAP_UNAVAILABLE"


# ---------- Reviewer's four ----------

@test
def RV1_dead_key_on_both_lookups_old_domain_is_not_benign():
    r = risk_score(vt_result("401", ""), vt_result("401", ""), NO_TYPO, OLD)
    assert r["verdict"] != "LIKELY_BENIGN", r
    assert r["verdict"] == "NEEDS_REVIEW" and len(r["incomplete"]) == 2, r


@test
def RV2_hash_40_engines_with_domain_lookup_failed_is_PHISHING():
    # "domain lookup" read both ways: VirusTotal domain lookup failed, and RDAP failed
    r1 = risk_score(vt_result("200", "40"), vt_result("500", ""), NO_TYPO, OLD)
    r2 = risk_score(vt_result("200", "40"), CLEAN_VT, NO_TYPO, RDAP_FAILED)
    assert r1["verdict"] == "PHISHING" and r2["verdict"] == "PHISHING", (r1, r2)


@test
def RV3_typosquat_with_RDAP_failed_is_40_not_PHISHING_not_BENIGN():
    ts = typosquat_check("paypa1-7f3a9c.com")
    assert ts["is_typosquat"], ts
    r = risk_score(CLEAN_VT, CLEAN_VT, ts, RDAP_FAILED)
    assert r["risk_score"] == 40, r
    assert r["verdict"] not in ("PHISHING", "LIKELY_BENIGN"), r
    assert r["verdict"] == "SUSPICIOUS", r


@test
def RV4_everything_answered_and_clean_is_LIKELY_BENIGN():
    r = risk_score(vt_result("200", "0"), vt_result("200", "0"), typosquat_check("github.com"), OLD)
    assert r == {"risk_score": 0, "verdict": "LIKELY_BENIGN", "reasons": [], "incomplete": []}, r


# ---------- NOT_APPLICABLE: no attachment (reviewer's conditions 1 and 3) ----------

@test
def P8_declared_no_attachment_clean_mail_is_LIKELY_BENIGN():
    h = hash_result("none", "", "")                 # lookup skipped: no status, no count
    assert h == ("NOT_APPLICABLE", None), h
    r = risk_score(h, CLEAN_VT, NO_TYPO, OLD)
    assert r["verdict"] == "LIKELY_BENIGN" and r["risk_score"] == 0, r
    assert r["reasons"] == ["no attachment declared"], r


@test
def P9_missing_empty_or_odd_marker_is_never_NOT_APPLICABLE():
    for field in ("", None, "None", "NONE", " none", "none ", "null", "$exec.attachment_sha256", "abc"):
        for status in ("", "200", "404"):
            h = hash_result(field, status, "0")
            assert h[0] != "NOT_APPLICABLE", (field, status, h)
            assert h == ("LOOKUP_FAILED", None), (field, status, h)   # never trusted as a lookup either


@test
def NA_empty_file_hash_is_an_attachment_not_a_marker():
    assert hash_result(EMPTY_FILE, "200", "0") == ("ANSWERED", 0)
    assert hash_result(EMPTY_FILE, "", "")[0] == "LOOKUP_FAILED"     # Shuffle "result too large" case


@test
def NA_does_not_rescue_a_mail_whose_other_checks_failed():
    na = hash_result("none", "", "")
    for domain_vt, age in [(("LOOKUP_FAILED", None), OLD), (("UNKNOWN", None), OLD),
                           (CLEAN_VT, RDAP_FAILED), (CLEAN_VT, classify_rdap(200, VERISIGN, '{"events":[]}', now=NOW))]:
        r = risk_score(na, domain_vt, NO_TYPO, age)
        assert r["verdict"] == "NEEDS_REVIEW", (domain_vt, age, r)
        assert "no attachment declared" in r["reasons"] and len(r["incomplete"]) == 1, r


@test
def NA_does_not_stop_PHISHING():
    r = risk_score(hash_result("none", "", ""), CLEAN_VT, TYPO, classify_rdap(200, VERISIGN, reg_body(3), now=NOW))
    assert r["verdict"] == "PHISHING" and r["risk_score"] == 80, r


@test
def NA_only_valid_for_the_attachment_not_the_sender_domain():
    r = risk_score(CLEAN_VT, ("NOT_APPLICABLE", None), NO_TYPO, OLD)
    assert r["verdict"] == "NEEDS_REVIEW", r


@test
def LIMIT_large_VT_report_missing_status_is_LOOKUP_FAILED_goes_to_review():
    # Shuffle replaces results over its size limit with {"success": false, "reason": "Result too large..."},
    # so $vt_attachment_hash.status resolves to "" for an attachment that really exists.
    h = hash_result(EICAR, "", "")
    assert h == ("LOOKUP_FAILED", None), h
    assert risk_score(h, CLEAN_VT, NO_TYPO, OLD)["verdict"] == "NEEDS_REVIEW"


# ---------- Safety sweep ----------

@test
def SWEEP_every_state_combination_runs_and_benign_needs_completeness():
    vt_states = [("ANSWERED", 0), ("ANSWERED", 2), ("ANSWERED", 3), ("ANSWERED", 40),
                 ("UNKNOWN", None), ("LOOKUP_FAILED", None)]
    ages = [OLD, classify_rdap(200, VERISIGN, reg_body(5), now=NOW),
            classify_rdap(200, VERISIGN, '{"events":[]}', now=NOW),
            classify_rdap(404, VERISIGN, "", now=NOW), classify_rdap(404, RDAP_ORG, NO_SERVICE, now=NOW),
            RDAP_FAILED, domain_age_days("x", get=fake_get(error=OSError("no route")))]
    hash_states = vt_states + [("NOT_APPLICABLE", None)]
    n = 0
    for h, d, t, a in itertools.product(hash_states, vt_states, (NO_TYPO, TYPO), ages):
        r = risk_score(h, d, t, a)  # would raise TypeError if None were ever compared with a number
        blocking = any(s in BLOCKING for s in (h[0], d[0], a["state"]))
        if r["verdict"] == "LIKELY_BENIGN":
            assert not blocking and r["risk_score"] < 30, (h, d, t, a, r)
        if r["verdict"] == "NEEDS_REVIEW":
            assert blocking and r["risk_score"] < 30, (h, d, t, a, r)
        n += 1
    assert n == 7 * 6 * 2 * 7


if __name__ == "__main__":
    failed = 0
    for fn in TESTS:
        try:
            fn()
            print("PASS ", fn.__name__)
        except AssertionError as e:
            failed += 1
            print("FAIL ", fn.__name__, "->", e)
        except Exception as e:
            failed += 1
            print("ERROR", fn.__name__, "->", type(e).__name__, e)
    print("\n%d tests, %d passed, %d failed" % (len(TESTS), len(TESTS) - failed, failed))
    sys.exit(1 if failed else 0)
