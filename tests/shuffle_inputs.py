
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
