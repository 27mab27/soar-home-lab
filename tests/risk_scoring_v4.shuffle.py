"""Phishing v4 risk scoring: M0 Decisions 3 and 4.

Every lookup returns a state and a value. The value means something only when
the state is ANSWERED. The classifiers are pure functions with no network
access, so the offline tests can hand them any status they want. The only
network call is in domain_age_days().

States
  VirusTotal (Decision 3): ANSWERED, UNKNOWN (404), LOOKUP_FAILED
                           + NOT_APPLICABLE for the attachment hash, only when the payload says "none"
  RDAP (Decision 4):       ANSWERED, UNKNOWN, NOT_REGISTERED, RDAP_UNAVAILABLE, LOOKUP_FAILED
Verdicts
  PHISHING (score >= 60), SUSPICIOUS (score >= 30),
  NEEDS_REVIEW (score < 30, but a check is UNKNOWN or LOOKUP_FAILED), LIKELY_BENIGN
"""
import json
import re
from datetime import datetime, timezone
from urllib.parse import urlparse

# States that stop a mail from being called LIKELY_BENIGN (Decision 3 and Decision 4).
# NOT_REGISTERED is not listed: its +30 already keeps the mail out of LIKELY_BENIGN ("yes, by score").
# RDAP_UNAVAILABLE is not listed: Decision 4 row 4 lets it end as LIKELY_BENIGN.
# NOTE: this rule exists in TWO places. risk_score() does not read this set; it decides blocking in
# its own branches (the incomplete.append lines). The tests use this set, and the SWEEP test checks
# that both agree on every state combination. Change one, change the other.
BLOCKING = {"UNKNOWN", "LOOKUP_FAILED"}


def as_int(v):
    """A missing or unreadable value stays missing (None), never 0."""
    try:
        return int(str(v).strip())
    except Exception:
        return None


# ---------- Decision 3: VirusTotal ----------

def vt_result(status_raw, malicious_raw):
    """One VirusTotal lookup -> (state, malicious count or None). Same rule for hash and domain."""
    status = as_int(status_raw)
    if status == 200:
        m = as_int(malicious_raw)
        return ("ANSWERED", m) if m is not None else ("LOOKUP_FAILED", None)  # 200 but count unreadable
    if status == 404:
        return ("UNKNOWN", None)
    return ("LOOKUP_FAILED", None)  # any other status, or no answer at all


NO_ATTACHMENT = "none"                    # the one explicit "no attachment" marker (decided 2026-12-05)
SHA256 = re.compile(r"^[a-f0-9]{64}$")


def hash_result(attachment_raw, status_raw, malicious_raw):
    """Attachment-hash lookup -> (state, malicious). NOT_APPLICABLE needs the exact marker.
    It is never inferred from a missing or empty field, or from a failed lookup."""
    if attachment_raw == NO_ATTACHMENT:
        return ("NOT_APPLICABLE", None)
    if not SHA256.match(str(attachment_raw)):
        return ("LOOKUP_FAILED", None)    # the gate should have rejected it; never trust a lookup for it
    return vt_result(status_raw, malicious_raw)


# ---------- Typosquat (unchanged from v3) ----------

def typosquat_check(domain):
    brands = ["microsoft", "google", "paypal", "apple", "amazon", "github", "netflix"]
    subs = {"0": "o", "1": "l", "3": "e", "5": "s", "7": "t", "@": "a"}
    normalized = domain.lower()
    for bad, good in subs.items():
        normalized = normalized.replace(bad, good)
    hits = [b for b in brands if b in normalized and b not in domain.lower()]
    return {"is_typosquat": len(hits) > 0, "impersonating": hits}


# ---------- Decision 4: RDAP ----------

def _rdap(state, age_days=None, reason=None, detail=None):
    return {"state": state, "age_days": age_days, "reason": reason, "detail": detail}


def classify_rdap(status, final_url, body_text, now=None):
    """Classify one RDAP answer. final_url is the address that finally answered (requests' r.url)."""
    now = now or datetime.now(timezone.utc)
    if status == 200:
        # A 200 that can't be used is LOOKUP_FAILED (decided 2026-12-05). The reason says which part failed.
        try:
            data = json.loads(body_text)
            reg_dates = [e.get("eventDate") for e in data.get("events", []) if e.get("eventAction") == "registration"]
        except Exception:
            return _rdap("LOOKUP_FAILED", reason="RDAP request failed", detail="unreadable 200 answer")
        if not reg_dates:
            return _rdap("UNKNOWN", reason="registration date missing")                       # row 2
        try:
            reg = datetime.fromisoformat(str(reg_dates[0]).replace("Z", "+00:00"))
            age_days = (now - reg).days
        except Exception:
            return _rdap("LOOKUP_FAILED", reason="registration date unreadable", detail=str(reg_dates[0])[:40])
        return _rdap("ANSWERED", age_days=age_days)                                           # row 1
    if status == 404:
        from_rdap_org = urlparse(final_url or "").hostname == "rdap.org"
        says_no_service = "No RDAP service" in (body_text or "")
        if from_rdap_org and says_no_service:
            return _rdap("RDAP_UNAVAILABLE", reason="RDAP unavailable for this TLD")          # row 4
        # Any 404 not recognised as rdap.org's "no service" answer falls back to row 3.
        return _rdap("NOT_REGISTERED", reason="domain not registered")                        # row 3
    return _rdap("LOOKUP_FAILED", reason="RDAP request failed", detail="HTTP %s" % status)    # row 5


def domain_age_days(domain, get=None):
    """The only network call. `get` can be swapped for a fake in tests."""
    if get is None:
        import requests
        get = requests.get
    try:
        r = get("https://rdap.org/domain/" + domain, timeout=10)
    except Exception as e:
        return _rdap("LOOKUP_FAILED", reason="timeout or connection error", detail=str(e)[:100])  # row 6
    return classify_rdap(r.status_code, r.url, r.text)


# ---------- Scoring ----------

def risk_score(hash_vt, domain_vt, typosquat, age):
    """hash_vt: (state, malicious) from hash_result(). domain_vt: from vt_result(). age: from classify_rdap().
    Points come only from ANSWERED evidence; every other state adds a reason instead.
    Which states block LIKELY_BENIGN is decided by the incomplete.append branches below, and must
    match BLOCKING at the top of this file."""
    score, reasons, incomplete = 0, [], []

    for what, (state, mal), points in (("attachment", hash_vt, 100), ("sender domain", domain_vt, 60)):
        if state == "ANSWERED":
            if mal >= 3:
                score += points
                reasons.append("%s flagged by %d engines" % (what, mal))
        elif state == "NOT_APPLICABLE" and what == "attachment":
            reasons.append("no attachment declared")  # reported, no points, does not block
        elif state == "UNKNOWN":
            incomplete.append("%s unknown to VirusTotal - check the mail" % what)
        else:
            incomplete.append("%s VirusTotal lookup failed - fix or retry the lookup" % what)

    if typosquat["is_typosquat"]:
        score += 40
        reasons.append("typosquat of %s" % typosquat["impersonating"])

    st = age["state"]
    if st == "ANSWERED":
        if age["age_days"] < 30:
            score += 40
            reasons.append("domain only %d days old" % age["age_days"])
    elif st == "NOT_REGISTERED":
        score += 30
        reasons.append(age["reason"])
    elif st == "RDAP_UNAVAILABLE":
        reasons.append(age["reason"])  # reported, no points, does not block
    else:  # UNKNOWN or LOOKUP_FAILED
        incomplete.append(age["reason"])

    if score >= 60:
        verdict = "PHISHING"          # positive evidence stands on its own
    elif score >= 30:
        verdict = "SUSPICIOUS"
    elif incomplete:
        verdict = "NEEDS_REVIEW"      # would be benign, but a check is incomplete
    else:
        verdict = "LIKELY_BENIGN"     # only when every check answered

    if verdict == "NEEDS_REVIEW":
        reasons.insert(0, "incomplete evidence")
    return {"risk_score": score, "verdict": verdict, "reasons": reasons + incomplete, "incomplete": incomplete}

# ---------- Shuffle inputs: the only lines that differ from the tested module ----------
# Shuffle replaces each variable reference in the triple quotes below before the code runs.
# A value that never arrives (a skipped node, or a result too large for Shuffle) becomes "" or
# stays as the literal reference text; both end up as None in as_int(). NOT_APPLICABLE is
# decided from the attachment field alone. (No dollar signs in comments: Shuffle would
# substitute them too.)
attachment    = """$exec.attachment_sha256"""
sender_domain = """$exec.sender_domain""".strip()

hash_vt = hash_result(attachment,
                      """$vt_attachment_hash.status""",
                      """$vt_attachment_hash.body.data.attributes.last_analysis_stats.malicious""")
domain_vt = vt_result("""$vt_sender_domain.status""",
                      """$vt_sender_domain.body.data.attributes.last_analysis_stats.malicious""")

ts  = typosquat_check(sender_domain)
age = domain_age_days(sender_domain)
result = risk_score(hash_vt, domain_vt, ts, age)
result["hash_lookup"]   = hash_vt[0]
result["domain_lookup"] = domain_vt[0]
result["typosquat"]     = ts
result["domain_age"]    = age
print(json.dumps(result))
