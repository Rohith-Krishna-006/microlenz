"""
Explanations + hallucination (grounding) check.

1. build_reasoning(): writes a plain-English reason for each verdict using ONLY facts that
   exist in the alert record (evidence from the playbook signals). Nothing is invented.
2. check_grounding(): verifies any explanation text (ours, or one written by an LLM such as
   the "Claude Sonnet - Reasoning & Synthesis" step of the retrieval flow) against the alert:
     * every IP / e-mail / URL / file name / hash / MITRE id / CVE must exist in the alert
     * every number must come from the alert or from the model score
     * claims ("sandbox is malicious", "sender is first-time", ...) must match the data
       (negations handled with NLTK) - missing data = unsupported, opposite data = contradiction
     * a stated verdict must match the real verdict; over-confident wording is flagged

CLI:
    python grounding.py --selftest
    python grounding.py --alert-id <ID> --text "Sandbox marked it malicious and IP 9.9.9.9 is Tor."
    python grounding.py --alert-id <ID> --file llm_summary.txt
"""
import argparse
import math
import re

import numpy as np
import pandas as pd

from . import config as C
from . import nlp_utils as nlp

# ------------------------------------------------------------------ evidence
def _val(feat, name):
    v = feat.get(name, np.nan)
    return None if v is None or (isinstance(v, float) and math.isnan(v)) or v == "missing" else v


def collect_evidence(raw, feat):
    """List of (direction, phrase) facts that are genuinely present in this alert."""
    ev = []
    for name, (direction, phrase) in C.SIGNAL_TEXT.items():
        if _val(feat, name) == 1:
            ev.append((direction, phrase))
    for name, (op, thr, direction, phrase) in C.NUMERIC_TEXT.items():
        v = _val(feat, name)
        if v is not None and ((op == ">=" and v >= thr) or (op == "<" and v < thr)):
            ev.append((direction, phrase.format(v=_fmt(v))))
    for (name, level), (direction, phrase) in C.CATEGORICAL_TEXT.items():
        if _val(feat, name) == level:
            ev.append((direction, phrase))
    # facts available even on a raw, un-enriched alert
    if _val(feat, "is_off_hours") == 1:
        ev.append(("tp", f"the alert occurred outside business hours (hour {int(feat['hour'])} UTC)"))
    if _val(feat, "severity_num") == 2:
        ev.append(("tp", "the SIEM rated the alert High severity"))
    if (_val(feat, "url_suspicious_words") or 0) >= 1:
        ev.append(("tp", "the URL contains suspicious words"))
    if _val(feat, "url_is_ip_host") == 1:
        ev.append(("tp", "the URL points to a bare IP address"))
    if _val(feat, "file_ext_risky") == 1:
        ev.append(("tp", "the file has a risky extension"))
    if _val(feat, "ip_is_private") == 1:
        ev.append(("fp", "the source IP is a private internal address"))
    return ev


def _fmt(v):
    return str(int(v)) if float(v).is_integer() else f"{float(v):.1f}"


def build_reasoning(title, verdict, p, evidence, coverage, guardrail=False):
    tp_ev = [t for d, t in evidence if d == "tp"][:5]
    fp_ev = [t for d, t in evidence if d == "fp"][:5]
    out = [f"The model gives this {title} alert a {p:.0%} probability of being a real incident, so the verdict is {verdict}."]
    if tp_ev:
        out.append("Evidence pointing to a real incident: " + "; ".join(tp_ev) + ".")
    if fp_ev:
        out.append("Evidence pointing to a false alarm: " + "; ".join(fp_ev) + ".")
    if not tp_ev and not fp_ev:
        out.append("No specific evidence was found in the alert record.")
    if coverage == 0:
        out.append("No playbook findings were available, so this rests on alert type, severity, timing and entity traits only.")
    if guardrail:
        out.append("Although the probability is low, there is no playbook evidence, so the alert goes to an analyst instead of being auto-closed.")
    elif verdict == "NEEDS REVIEW":
        out.append("The evidence is not strong enough either way, so an analyst should review it.")
    return " ".join(out)


# ------------------------------------------------------------------ grounding check
EXT = r"(?:exe|dll|docx?|xlsx?|xlsm|docm|pptx?|pdf|zip|apk|ipa|js|ps1|msi|iso|scr|bat|lnk)"
ENTITY_PATTERNS = {
    "IP address": r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
    "e-mail": r"[\w.+-]+@[\w-]+\.[\w.-]*\w",
    "URL": r"https?://[^\s\"'<>]+[^\s\"'<>.,;:)]",
    "file name": rf"\b[\w-]+\.{EXT}\b",
    "SHA-256": r"\b[a-fA-F0-9]{64}\b",
    "MITRE id": r"\bT\d{4}(?:\.\d{3})?\b",
    "CVE": r"\bCVE-\d{4}-\d{4,7}\b",
}

# claim -> (alternative keyword sets, feature, expected value when the claim is asserted)
def _L(*words):
    return {nlp.normalize(w) for w in words}

CLAIMS = [
    ([_L("tor"), _L("anonymizer"), _L("anonymizing")], "ip_is_anonymizer", 1),
    ([_L("ip", "before"), _L("seen", "before")], "ip_seen_before_for_user", 1),
    ([_L("location", "new")], "new_location_for_user", 1),
    ([_L("suspicious", "activity"), _L("suspicious", "followed")], "post_activity_suspicious", 1),
    ([_L("travels", "work")], "user_travels_for_work", 1),
    ([_L("forwarded", "external"), _L("forwarding", "external")], "forwarding_external_unknown", 1),
    ([_L("deletes", "original")], "forwarding_deletes_original", 1),
    ([_L("first", "time", "sender")], "sender_first_time", 1),
    ([_L("return", "path", "match")], "sender_mismatch_return_path", 1, "inverted"),      # "do not match" asserts a mismatch
    ([_L("return", "path", "mismatch")], "sender_mismatch_return_path", 1),
    ([_L("quarantined", "before")], "zap_quarantined_before_click", 1),
    ([_L("signed", "trusted")], "file_signed_trusted", 1),
    ([_L("executed", "opened"), _L("file", "executed"), _L("link", "opened"), _L("attachment", "opened")], "executed_or_opened", 1),
    ([_L("follow", "activity", "observed")], "followon_activity", 1),
    ([_L("command", "control")], "c2_traffic_observed", 1),
    ([_L("exploitation", "confirmed")], "exploit_confirmed", 1),
    ([_L("sensitive", "data")], "sensitive_data_involved", 1),
    ([_L("lateral", "movement")], "lateral_movement_observed", 1),
    ([_L("campaign")], "campaign_linked", 1),
    ([_L("broad", "permissions")], "broad_permissions", 1),
    ([_L("leaving", "organisation"), _L("leaving", "organization")], "user_departing", 1),
    ([_L("outside", "business", "hours"), _L("off", "hours")], "is_off_hours", 1),
    ([_L("sandbox", "malicious")], "sandbox_verdict", "malicious"),
    ([_L("sandbox", "suspicious")], "sandbox_verdict", "suspicious"),
    ([_L("sandbox", "clean")], "sandbox_verdict", "clean"),
    ([_L("hash", "known", "bad")], "file_hash_reputation", "known_bad"),
    ([_L("hash", "known", "good")], "file_hash_reputation", "known_good"),
    ([_L("reputation", "score")], "ip_reputation_score", "present"),
    ([_L("spf"), _L("dkim"), _L("dmarc")], "email_auth_fail_count", "present"),
    ([_L("domain", "days", "old")], "sender_domain_age_days", "present"),
]
OVERCONFIDENT = re.compile(r"\b(definitely|certainly|undoubtedly|guaranteed|100\s?%|without (?:a )?doubt|beyond doubt)\b", re.I)
VERDICT_STATED = re.compile(r"(?:verdict\s+(?:is|was)|classified as|labell?ed as|marked as|flagged as|confirmed as)\s+(?:an?\s+)?(true positive|false positive|needs review)", re.I)


def _source_text(raw):
    return " | ".join(str(v).lower() for v in raw.values() if v is not None and not (isinstance(v, float) and math.isnan(v)))


def _allowed_numbers(feat, p):
    allowed = {"30"}                                             # "last 30 days" is fixed playbook wording
    allowed |= {str(round(p * 100)), str(round(p * 100) - 1), str(round(p * 100) + 1),
                str(round(C.THRESH_TP * 100)), str(round(C.THRESH_FP * 100))}
    for name in C.NUMERIC_ENRICH + ["hour", "severity_num"]:
        v = _val(feat, name)
        if v is not None:
            allowed |= {_fmt(v), str(int(round(v))), f"{float(v):.2f}".rstrip("0").rstrip(".")}
    return allowed


def check_grounding(text, raw, feat, verdict, p):
    """Returns dict(status, issues). raw = raw alert row (dict); feat = feature row (dict-like)."""
    issues = []
    text = str(text or "")
    src = _source_text(raw)

    # 1. entities must exist in the alert record
    stripped = text
    for label, pat in ENTITY_PATTERNS.items():
        for m in re.findall(pat, text):
            if m.lower() not in src:
                issues.append(f"ungrounded {label}: {m}")
            stripped = stripped.replace(m, " ")

    # 2. numbers must come from the alert or the model score
    allowed = _allowed_numbers(feat, p)
    for num in re.findall(r"\b\d+(?:\.\d+)?", stripped):
        if num not in allowed and num.rstrip("0").rstrip(".") not in allowed:
            issues.append(f"unverified number: {num}")

    # 3. claims must match the data (NLTK lemmas + negation). The alert's own title is not a claim.
    title = str(raw.get("title") or "")
    claim_text = re.sub(re.escape(title), " this alert ", text, flags=re.I) if title else text
    for sent in nlp.sentences(claim_text):
        for clause in re.split(r"[;:]| but ", sent):          # one fact at a time: a negation must not leak into its neighbours
            lem = nlp.lemmas(clause, drop_stopwords=False)
            negated = nlp.has_negation(clause)
            for entry in CLAIMS:
                alternatives, feature, expected = entry[:3]
                inverted = len(entry) > 3 and entry[3] == "inverted"
                if not any(alt <= lem for alt in alternatives):
                    continue
                asserts_feature = (not negated) if not inverted else negated
                actual = _val(feat, feature)
                if actual is None:
                    issues.append(f"unsupported claim (no data for {feature}): \"{clause.strip()[:90]}\"")
                elif expected == "present":
                    continue
                elif asserts_feature and actual != expected:
                    issues.append(f"contradiction ({feature} = {actual}): \"{clause.strip()[:90]}\"")
                elif not asserts_feature and actual == expected:
                    issues.append(f"contradiction ({feature} = {actual}): \"{clause.strip()[:90]}\"")

    # 4. verdict + confidence wording
    for stated in VERDICT_STATED.findall(text):
        if stated.upper() != verdict:
            issues.append(f"verdict mismatch: text says {stated.upper()}, model says {verdict}")
    if OVERCONFIDENT.search(text) and 0.05 < p < 0.95:
        issues.append(f"over-confident wording but model probability is only {p:.0%}")

    issues = list(dict.fromkeys(issues))
    return {"status": "FAIL" if issues else "PASS", "issues": issues}


# ------------------------------------------------------------------ CLI
def _selftest():
    raw = {"alert_id": "A1", "title": "Credential Phishing", "source_ip": "5.5.5.5", "recipient_email": "a.b@ameri.in",
           "url": "http://secure-login-verify.net/auth", "mitre_techniques": "T1566.002"}
    feat = {"sandbox_verdict": "clean", "sender_first_time": 1, "ip_reputation_score": 82.0, "hour": 3, "is_off_hours": 1,
            "campaign_linked": np.nan, "email_auth_fail_count": 3.0}
    cases = [
        ("grounded", "The sender is a first-time sender and the IP reputation risk score is 82.", True),
        ("invented IP", "Traffic came from IP 9.9.9.9 which is a Tor exit node.", False),
        ("contradicted sandbox", "The sandbox verdict is malicious.", False),
        ("no data for claim", "The alert is linked to a wider campaign.", False),
        ("invented number", "The message reached 250 recipients.", False),
        ("wrong verdict", "The verdict is FALSE POSITIVE.", False),
        ("over-confident", "This is definitely an attack.", False),
    ]
    print(f"{'case':22s} {'expected':9s} result")
    ok = True
    for name, text, should_pass in cases:
        r = check_grounding(text, raw, feat, "TRUE POSITIVE", 0.85)
        good = (r["status"] == "PASS") == should_pass
        ok &= good
        print(f"{name:22s} {'PASS' if should_pass else 'FAIL':9s} {r['status']}  {'OK' if good else '<-- UNEXPECTED'}  {r['issues'][:1]}")
    print("self-test:", "all good" if ok else "FAILED")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--alert-id")
    ap.add_argument("--text")
    ap.add_argument("--file")
    ap.add_argument("--model")
    a = ap.parse_args()
    if a.selftest:
        return _selftest()
    if not a.alert_id or not (a.text or a.file):
        ap.error("need --alert-id and --text/--file (or --selftest)")
    from predict import load_model, read_alerts, score          # lazy: avoids circular import
    df = read_alerts(C.REAL_ALERTS_XLSX)
    df["alert_id"] = df["alert_id"].astype(str)
    df = df[df["alert_id"] == str(a.alert_id)].reset_index(drop=True)
    if df.empty:
        raise SystemExit("alert_id not found in real alerts")
    name, model = load_model(a.model)
    scored = score(df, model)
    text = a.text or open(a.file, encoding="utf-8").read()
    res = check_grounding(text, df.iloc[0].to_dict(), scored["X"].iloc[0].to_dict(), scored["verdict"][0], float(scored["p"][0]))
    print(f"model {name} | verdict {scored['verdict'][0]} | P(TP) {scored['p'][0]:.2f}")
    print(f"grounding check: {res['status']}")
    for i in res["issues"]:
        print("  -", i)


if __name__ == "__main__":
    main()
