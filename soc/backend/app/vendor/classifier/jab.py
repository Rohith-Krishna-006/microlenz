"""
JAB - independent evidence reviewer for ML predictions.

(Assumption: "JAB" is not defined anywhere in the original project, so it is implemented here as a
 *judge* that re-reads each alert's evidence and decides whether the ML prediction is supported.)

For every alert JAB:
  1. collects evidence from the alert record (playbook findings if present, raw SIEM fields otherwise)
     and turns it into a signed evidence score  (+ = real incident, - = false alarm);
  2. forms its OWN opinion from the evidence only - it never looks at the ML probability;
  3. compares that opinion with the ML call (P(TP) >= 0.5 -> TP, else FP) and returns
        CORRECT       evidence clearly supports the ML call
        INCORRECT     evidence clearly contradicts the ML call
        INCONCLUSIVE  evidence is too thin/mixed to say either way (e.g. raw alert with no enrichment)

JAB is rule-based and offline (no LLM, no network). Rules and weights are at the top of this file.

CLI:
    python jab.py                          # review reports/alert_verdicts.xlsx -> reports/jab_review.xlsx
    python jab.py --input reports/alert_verdicts.xlsx --enrichment findings.xlsx
    python jab.py --selftest
"""
import argparse
import math
import re
import sys

import numpy as np
import pandas as pd

from . import config as C

# ---------------------------------------------------------------- tunable rules
DECISIVE = 2.5          # |net evidence| needed before JAB commits to TP or FP
RAW_CAP = 3.0           # raw (un-enriched) evidence is weaker: its total is capped at +/- this
ML_THRESHOLD = 0.5      # ML binary call used for the review (same as feedback.py ingest)

# weights for playbook signals (default 1.0). Strong, hard-to-fake findings count double.
SIGNAL_WEIGHT = {
    "c2_traffic_observed": 2.0, "exploit_confirmed": 2.0, "lateral_movement_observed": 2.0,
    "followon_activity": 1.5, "post_activity_suspicious": 1.5, "ip_is_anonymizer": 1.5,
    "forwarding_external_unknown": 1.5, "executed_or_opened": 1.0,
    "zap_quarantined_before_click": 2.0, "file_signed_trusted": 1.5, "ip_seen_before_for_user": 1.5,
    "user_travels_for_work": 1.0,
}
CATEGORICAL_WEIGHT = {("sandbox_verdict", "malicious"): 2.5, ("sandbox_verdict", "suspicious"): 1.5,
                      ("sandbox_verdict", "clean"): 2.5, ("file_hash_reputation", "known_bad"): 2.5,
                      ("file_hash_reputation", "known_good"): 2.5}
NUMERIC_WEIGHT = {"ip_reputation_score": 1.5, "email_auth_fail_count": 1.0, "sender_domain_age_days": 1.0,
                  "block_delay_seconds": 0.5, "prior_similar_alerts_30d": 0.5, "recipients_count": 0.5,
                  "activity_volume_zscore": 1.0}
# if a key TP finding was checked and is explicitly absent (0), that is mild evidence of a false alarm
ABSENCE_COUNTS = {"c2_traffic_observed", "exploit_confirmed", "lateral_movement_observed",
                  "followon_activity", "post_activity_suspicious", "executed_or_opened"}
MASQUERADE = re.compile(r"(svchost|lsass|csrss|explorer|update_?installer|systemupdate|freevpn)", re.I)


def _val(feat, name):
    v = feat.get(name, np.nan)
    return None if v is None or (isinstance(v, float) and math.isnan(v)) or v == "missing" else v


def _fmt(v):
    return str(int(v)) if float(v).is_integer() else f"{float(v):.1f}"


def collect_signed_evidence(raw, feat):
    """-> (playbook_items, raw_items); item = (signed_weight, text). Positive weight = real incident."""
    play, rawev = [], []
    sign = {"tp": 1, "fp": -1}

    for name, (direction, phrase) in C.SIGNAL_TEXT.items():
        v = _val(feat, name)
        if v == 1:
            play.append((sign[direction] * SIGNAL_WEIGHT.get(name, 1.0), phrase))
        elif v == 0 and name in ABSENCE_COUNTS:
            play.append((-0.5, f"checked and not observed: {name.replace('_', ' ')}"))
    for name, (op, thr, direction, phrase) in C.NUMERIC_TEXT.items():
        v = _val(feat, name)
        if v is not None and ((op == ">=" and v >= thr) or (op == "<" and v < thr)):
            play.append((sign[direction] * NUMERIC_WEIGHT.get(name, 1.0), phrase.format(v=_fmt(v))))
    for (name, level), (direction, phrase) in C.CATEGORICAL_TEXT.items():
        if _val(feat, name) == level:
            play.append((sign[direction] * CATEGORICAL_WEIGHT.get((name, level), 1.0), phrase))

    # ---- raw SIEM evidence (available even without enrichment; deliberately weaker)
    url = str(raw.get("url") or "") if _val(raw, "url") else ""
    if url:
        if re.match(r"https?://\d+\.\d+\.\d+\.\d+", url):
            rawev.append((1.5, "URL points to a bare IP address"))
        if re.search(r"payload|evil|\.php\?|/auth", url, re.I):
            rawev.append((1.5, "URL path/host contains attack-style keywords"))
        elif (_val(feat, "url_suspicious_words") or 0) >= 1:
            rawev.append((0.75, "URL contains suspicious words"))
        if _val(feat, "url_internal_domain") == 1 and "redirect?url=" not in url:
            rawev.append((-0.5, "URL is on the organisation's own domain"))
        if "redirect?url=http" in url:
            rawev.append((0.75, "internal URL redirects to an external site"))
    fname = str(raw.get("file_name_sha256") or "") if _val(raw, "file_name_sha256") else ""
    if fname:
        if _val(feat, "file_ext_risky") == 1:
            rawev.append((1.0, "file has a risky extension"))
        if MASQUERADE.search(fname.split(" / ")[0]):
            rawev.append((1.0, "file name imitates a system/update/VPN tool"))
    if _val(feat, "ip_is_private") == 1:
        rawev.append((-1.0, "source IP is a private internal address"))
    if _val(feat, "is_off_hours") == 1:
        rawev.append((0.5, "alert occurred outside business hours"))
    sev = _val(feat, "severity_num")
    if sev is not None and sev >= 2:
        rawev.append((0.5, "SIEM severity is High or Critical"))
    elif sev == 0:
        rawev.append((-0.5, "SIEM severity is Low"))
    return play, rawev


def review(raw, feat, p, ml_verdict=None):
    """Review one ML prediction. raw/feat: dicts; p: ML P(TP). Returns a dict of JAB columns."""
    play, rawev = collect_signed_evidence(raw, feat)
    play_sum = sum(w for w, _ in play)
    raw_sum = float(np.clip(sum(w for w, _ in rawev), -RAW_CAP, RAW_CAP))
    net = play_sum + raw_sum
    opinion = "TRUE POSITIVE" if net >= DECISIVE else "FALSE POSITIVE" if net <= -DECISIVE else "INCONCLUSIVE"
    ml_call = "TRUE POSITIVE" if p >= ML_THRESHOLD else "FALSE POSITIVE"
    if opinion == "INCONCLUSIVE":
        rv = "INCONCLUSIVE"
    else:
        rv = "CORRECT" if opinion == ml_call else "INCORRECT"

    top = sorted(play + rawev, key=lambda x: -abs(x[0]))[:4]
    ev_txt = "; ".join(f"{t} ({w:+.1f})" for w, t in top) or "no usable evidence in the alert record"
    level = "playbook findings" if play else "raw alert fields only"
    if rv == "INCONCLUSIVE":
        why = (f"Evidence is too thin or mixed (net {net:+.1f}, need +/-{DECISIVE}) to judge the ML call "
               f"{ml_call}. Basis: {level}. Seen: {ev_txt}.")
    elif rv == "CORRECT":
        why = f"Evidence supports the ML call {ml_call} (net {net:+.1f}). Basis: {level}. Key: {ev_txt}."
    else:
        why = (f"Evidence points to {opinion} (net {net:+.1f}) but the ML call was {ml_call}. "
               f"Basis: {level}. Key: {ev_txt}.")
    return dict(jab_review=rv, jab_opinion=opinion, jab_ml_call=ml_call, jab_evidence_score=round(net, 2),
                jab_playbook_score=round(play_sum, 2), jab_raw_score=round(raw_sum, 2),
                jab_evidence_basis=level, jab_rationale=why)


# ---------------------------------------------------------------- batch helpers
def review_frame(df_raw, X, p, ml_verdicts=None):
    """df_raw: raw alerts (+enrichment cols), X: build_features(df_raw), p: ML P(TP) -> DataFrame."""
    rows = []
    for i in range(len(df_raw)):
        rows.append(review(df_raw.iloc[i].to_dict(), X.iloc[i].to_dict(), float(p[i]),
                           None if ml_verdicts is None else ml_verdicts[i]))
    return pd.DataFrame(rows, index=df_raw.index)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--input", default=str(C.REPORT_DIR / "alert_verdicts.xlsx"), help="output of predict.py")
    ap.add_argument("--alerts", default=str(C.REAL_ALERTS_XLSX))
    ap.add_argument("--enrichment")
    ap.add_argument("--output", default=str(C.REPORT_DIR / "jab_review.xlsx"))
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        return selftest()

    from features import build_features
    from predict import read_alerts, read_table
    v = pd.read_excel(a.input, sheet_name="Verdicts")
    v["alert_id"] = v["alert_id"].astype(str)
    raw = read_alerts(a.alerts)
    raw["alert_id"] = raw["alert_id"].astype(str)
    if a.enrichment:
        enr = read_table(a.enrichment).drop_duplicates("alert_id")
        enr["alert_id"] = enr["alert_id"].astype(str)
        raw = raw.drop(columns=[c for c in enr.columns if c != "alert_id" and c in raw.columns]).merge(enr, on="alert_id", how="left")
    raw = raw.drop_duplicates("alert_id").set_index("alert_id").loc[v["alert_id"]].reset_index()
    X = build_features(raw)
    j = review_frame(raw, X, v["p_true_positive"].to_numpy(), v["verdict"].tolist())
    out = pd.concat([v[["alert_id", "title", "severity", "verdict", "p_true_positive"]].rename(
        columns={"verdict": "ml_verdict"}), j], axis=1)
    C.REPORT_DIR.mkdir(exist_ok=True)
    summ = out.groupby(["title", "jab_review"]).size().unstack(fill_value=0)
    with pd.ExcelWriter(a.output) as xw:
        out.to_excel(xw, sheet_name="JAB_Review", index=False)
        summ.to_excel(xw, sheet_name="Summary_by_alert_type")
        pd.DataFrame({"note": ["JAB reviews each ML call from alert evidence only (rule-based, offline).",
                               "INCONCLUSIVE = not enough evidence; it is NOT a pass.",
                               "JAB output is an automated opinion, not analyst validation."]}).to_excel(xw, sheet_name="README", index=False)
    print(f"JAB reviewed {len(out)} ML predictions")
    print(out["jab_review"].value_counts().to_string())
    print(f"-> {a.output}")


def selftest():
    base = {"title": "x"}
    cases = [
        ("enriched TP, ML says TP", dict(sandbox_verdict="malicious", c2_traffic_observed=1.0, executed_or_opened=1.0), 0.9, "CORRECT"),
        ("enriched FP, ML says TP", dict(sandbox_verdict="clean", zap_quarantined_before_click=1.0, file_signed_trusted=1.0), 0.9, "INCORRECT"),
        ("enriched FP, ML says FP", dict(sandbox_verdict="clean", file_hash_reputation="known_good"), 0.1, "CORRECT"),
        ("no evidence", dict(), 0.6, "INCONCLUSIVE"),
    ]
    ok = True
    for name, feat, p, want in cases:
        got = review(base, feat, p)["jab_review"]
        ok &= got == want
        print(f"{name:28s} want {want:12s} got {got:12s} {'OK' if got == want else '<-- UNEXPECTED'}")
    print("self-test:", "all good" if ok else "FAILED")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
