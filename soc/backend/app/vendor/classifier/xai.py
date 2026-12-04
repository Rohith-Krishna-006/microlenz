"""
Explainable-AI (XAI) layer for the SOC Alert Review Micro-Agent.

Pure functions, no LangGraph import. review_agent.py calls them; nothing here can change a prediction, a JAB
result, the routing or `human_review_required` -- it only describes them.

Three explanations are produced SEPARATELY (never blended into one story):
    ml       how the trained model scored the alert (per-feature contributions)
    jab      why JAB reached its review result (its own signed evidence items, scores and thresholds)
    routing  why the LangGraph router sent the alert to the result node or to a human analyst
plus `missing_evidence` and `limitations`.

Where every number comes from (nothing is invented):
    contributions   XGBoost native TreeSHAP (Booster.predict(pred_contribs=True)) or CatBoost native ShapValues.
                    They must add up to the model's own probability (ADDITIVITY_TOL) or the result is "unreliable".
                    Other models (e.g. RandomForest) have no native method -> status "unsupported_model", no fake explanation.
    JAB evidence    jab.collect_signed_evidence() (JAB's own function) + jab.RAW_CAP; the recomputed net must equal the
                    net JAB reported, otherwise the JAB explanation is "unreliable".
    thresholds      config.THRESH_TP / THRESH_FP and jab.DECISIVE / RAW_CAP / ML_THRESHOLD -- read, never copied.
    missing items   JAB's own weight tables (SIGNAL_WEIGHT / NUMERIC_WEIGHT / CATEGORICAL_WEIGHT) for absent fields.

What an explanation is NOT: it does not show a prediction is correct. It describes how the model and the JAB rules
arrived at their output. The real alerts carry no analyst labels, so correctness cannot be established here.
"""
import math

import numpy as np
import pandas as pd

from . import config as C
from . import features as F
from . import jab

SCHEMA_VERSION = 1
ADDITIVITY_TOL = 1e-4          # worst error measured on 4,600 rows was 4.2e-7; this leaves a wide numerical margin
N_TOWARD_TP = 5                # drivers shown toward TRUE POSITIVE
N_TOWARD_FP = 3                # drivers shown toward FALSE POSITIVE
N_MISSING_SHOWN = 3
MIN_SHOWN = 0.001              # a driver must display as non-zero at 3 decimals; smaller ones stay in other_present_features_net
N_WOULD_ADD = 5
TIMING_GROUP = ("hour", "is_off_hours", "dayofweek", "is_weekend")
DEST_RESULT = "prepare_review_result"
DEST_HUMAN = "human_analyst_review"
NOT_AVAILABLE = "not available"
JAB_ROUNDING = 0.0051          # jab.review() rounds its scores to 2 decimals

# ---------------------------------------------------------------- neutral, non-directional feature labels
FEATURE_LABELS = {
    "severity_num": "SIEM severity (0 = low, 1 = medium, 2 = high, 3 = critical)",
    "hour": "hour of day (UTC)",
    "dayofweek": "day of week (0 = Monday ... 6 = Sunday, UTC)",
    "is_off_hours": "outside business hours (before 07:00 or from 19:00 UTC)",
    "is_weekend": "weekend (Saturday or Sunday, UTC)",
    "has_user": "alert names an affected user",
    "has_device": "alert names an affected device",
    "has_ip": "alert has a source IP",
    "has_recipient": "alert has a recipient email",
    "has_file": "alert involves a file",
    "has_url": "alert involves a URL",
    "ip_is_private": "source IP is in a private range",
    "file_ext_risky": "file has a risky extension",
    "url_is_ip_host": "URL host is a raw IP address",
    "url_is_https": "URL uses https",
    "url_internal_domain": "URL is on the organisation's own domain",
    "url_suspicious_words": "number of suspicious words in the URL",
    "desc_failed_attempts": "description mentions failed login or authentication attempts",
    "desc_repeated": "description mentions repeated or multiple events",
    "desc_success_after": "description mentions a successful login after earlier events",
    "desc_unusual": "description mentions unusual, unfamiliar or new activity",
    "desc_compromise_terms": "description uses account-compromise wording (brute force, spraying, takeover)",
    "desc_expected_terms": "description mentions known, approved or expected activity",
    "desc_blocked_terms": "description says the activity was blocked, denied or locked out",
    "product": "reporting product",
    "alert_category": "alert category",
    "playbook_type": "alert type (mapped from the alert title)",
    "mitre_techniques": "MITRE ATT&CK techniques",
    "user_role": "user role (from the alert, otherwise guessed from the account name)",
    "ip_reputation_score": "IP reputation risk score",
    "email_auth_fail_count": "email authentication checks failed (SPF/DKIM/DMARC)",
    "sender_domain_age_days": "sender domain age (days)",
    "block_delay_seconds": "block delay (seconds)",
    "prior_similar_alerts_30d": "similar alerts in the last 30 days",
    "recipients_count": "number of recipients",
    "activity_volume_zscore": "activity volume z-score",
    "sandbox_verdict": "sandbox verdict",
    "file_hash_reputation": "file hash reputation",
}


def feature_label(name):
    """Neutral label for a model feature. Playbook yes/no findings get 'playbook finding: <name>'."""
    return FEATURE_LABELS.get(name) or f"playbook finding: {name.replace('_', ' ')}"


# ---------------------------------------------------------------- small helpers
def _absent(v):
    """Same notion of 'not in the alert' as jab._val: None, NaN, or the string 'missing' (how categoricals are encoded)."""
    return v is None or (isinstance(v, float) and math.isnan(v)) or (isinstance(v, str) and v == "missing")


def _display(v):
    if _absent(v):
        return NOT_AVAILABLE
    if isinstance(v, np.generic):
        v = v.item()
    if isinstance(v, float):
        return int(v) if v.is_integer() else round(v, 3)
    return v


def _r(x, n=3):
    return None if x is None else round(float(x), n)


def _sigmoid(z):
    return 1.0 / (1.0 + math.exp(-z))


class UnsupportedModel(Exception):
    """The loaded model has no reliable native contribution method."""


# ---------------------------------------------------------------- 1. ML explanation (model only)
def contributions(model, X):
    """-> dict(names, values, bias, method, family). Contributions are in log-odds; positive = toward TRUE POSITIVE.

    values.sum() + bias is the model's raw score, so sigmoid(values.sum() + bias) is its probability."""
    steps = getattr(model, "named_steps", None)
    if steps and "pre" in steps and "clf" in steps and type(steps["clf"]).__name__ == "XGBClassifier":
        import xgboost as xgb
        Xt = steps["pre"].transform(X)
        names = list(Xt.columns)
        booster = steps["clf"].get_booster()
        if list(booster.feature_names or []) != names:
            raise ValueError("the pipeline's output columns do not match the XGBoost booster's feature names")
        out = booster.predict(xgb.DMatrix(Xt), pred_contribs=True)[0]
        return dict(names=names, values=np.asarray(out[:-1], dtype=float), bias=float(out[-1]),
                    method="XGBoost native TreeSHAP (pred_contribs)", family="XGBoost")
    if type(model).__name__ == "CatBoostClassifier":
        from catboost import Pool
        names = list(model.feature_names_)
        if set(names) != set(F.FEATURE_COLS):
            raise ValueError("the CatBoost model's features do not match features.FEATURE_COLS")
        out = model.get_feature_importance(Pool(X[names], cat_features=list(F.CAT_COLS)), type="ShapValues")[0]
        return dict(names=names, values=np.asarray(out[:-1], dtype=float), bias=float(out[-1]),
                    method="CatBoost native ShapValues", family="CatBoost")
    raise UnsupportedModel(f"{type(model).__name__} has no native per-feature contribution method")


def explain_ml(model, model_name, features, p, verdict):
    """Explain how the trained model produced `p` for this alert. Never raises; returns a status-tagged dict."""
    base = dict(status="ok", model=model_name, verdict=verdict, p_true_positive=_r(p),
                thresholds={"true_positive_at_or_above": C.THRESH_TP, "false_positive_at_or_below": C.THRESH_FP})
    try:
        X = pd.DataFrame([features])[F.FEATURE_COLS]
        c = contributions(model, X)
    except UnsupportedModel as e:
        return {**base, "status": "unsupported_model", "reason": str(e)}
    except Exception as e:
        return {**base, "status": "unavailable", "reason": f"{type(e).__name__}: {e}"}

    total = float(c["values"].sum())
    err = abs(_sigmoid(total + c["bias"]) - float(p))
    if not err <= ADDITIVITY_TOL:
        return {**base, "status": "unreliable", "method": c["method"], "additivity_error": float(err),
                "reason": (f"the contributions do not add up to the model's probability (error {err:.2e}, "
                           f"allowed {ADDITIVITY_TOL:g}); they are not shown")}

    contrib = dict(zip(c["names"], c["values"]))
    present = [(n, v) for n, v in contrib.items() if not _absent(features.get(n))]
    missing = [(n, v) for n, v in contrib.items() if _absent(features.get(n))]
    up = sorted([t for t in present if t[1] >= MIN_SHOWN], key=lambda t: (-t[1], t[0]))[:N_TOWARD_TP]
    down = sorted([t for t in present if t[1] <= -MIN_SHOWN], key=lambda t: (t[1], t[0]))[:N_TOWARD_FP]
    shown = sum(v for _, v in up) + sum(v for _, v in down)
    abs_total = float(np.abs(c["values"]).sum())
    abs_missing = float(sum(abs(v) for _, v in missing))
    row = lambda n, v: {"feature": n, "label": feature_label(n), "value": _display(features.get(n)), "contribution": _r(v)}
    timing = [(n, contrib[n]) for n in TIMING_GROUP if n in contrib and not _absent(features.get(n))]
    out = {
        **base,
        "method": c["method"],
        "confidence": _r(max(p, 1 - p)),
        "confidence_note": "max(p, 1-p) as defined in predict.py; calibration has not been assessed",
        "baseline_probability": _r(_sigmoid(c["bias"])),
        "baseline_log_odds": _r(c["bias"]),
        "baseline_note": f"average model output; it reflects the training data ({getattr(C.TRAIN_XLSX, 'name', 'training set')}), not real alert prevalence",
        "units": "log-odds; positive pushes toward TRUE POSITIVE, negative toward FALSE POSITIVE",
        "total_contribution": _r(total),
        "additivity_error": float(err),
        "drivers_toward_true_positive": [row(n, v) for n, v in up],
        "drivers_toward_false_positive": [row(n, v) for n, v in down],
        "other_present_features_net": _r(sum(v for _, v in present) - shown),
        "missing_inputs": {
            "count": len(missing),
            "net_contribution": _r(sum(v for _, v in missing)),
            "share_of_total_abs": _r(abs_missing / abs_total if abs_total else 0.0, 2),
            "largest": [{"feature": n, "label": feature_label(n), "contribution": _r(v)}
                        for n, v in sorted(missing, key=lambda t: (-abs(t[1]), t[0]))[:N_MISSING_SHOWN]],
            "note": ("Fields the alert did not contain. The model handles missing values natively, so their absence moves "
                     "the score. This is not evidence about the alert."),
        },
        "groups": {"timing": {"members": [n for n, _ in timing], "net_contribution": _r(sum(v for _, v in timing)),
                              "note": "these features overlap, so the model splits one fact's credit between them"}},
    }
    out["summary"] = _ml_summary(out)
    return out


def _ml_summary(m):
    s = [f"The {m['model']} model scored this alert P(TP) = {m['p_true_positive']} (baseline {m['baseline_probability']}); "
         f"verdict {m['verdict']}."]
    if m["drivers_toward_true_positive"]:
        d = m["drivers_toward_true_positive"][0]
        s.append(f"Largest push toward TRUE POSITIVE: {d['label']} = {d['value']} ({d['contribution']:+.3f}).")
    if m["drivers_toward_false_positive"]:
        d = m["drivers_toward_false_positive"][0]
        s.append(f"Largest push toward FALSE POSITIVE: {d['label']} = {d['value']} ({d['contribution']:+.3f}).")
    mi = m["missing_inputs"]
    if mi["count"]:
        s.append(f"{mi['count']} inputs were missing; their net effect was {mi['net_contribution']:+.3f} log-odds "
                 f"({mi['share_of_total_abs']:.0%} of the total movement) and is not evidence about the alert.")
    s.append("This describes how the model scored the alert; it does not show the prediction is correct.")
    return " ".join(s)


# ---------------------------------------------------------------- 2. JAB explanation (evidence rules only)
def explain_jab(state):
    """Explain the JAB review using JAB's own evidence function, constants and reported scores."""
    j = state.get("jab")
    if not j:
        err = state.get("error")
        return {"status": "skipped", "reason": "JAB did not run" + (f" ({err['code']} at {err['stage']})" if err else "")}
    play, rawev = jab.collect_signed_evidence(state["alert_row"], state["features"])
    play_sum = float(sum(w for w, _ in play))
    raw_uncapped = float(sum(w for w, _ in rawev))
    raw_sum = float(np.clip(raw_uncapped, -jab.RAW_CAP, jab.RAW_CAP))
    net = play_sum + raw_sum
    matches = (abs(net - j["jab_evidence_score"]) <= JAB_ROUNDING and abs(play_sum - j["jab_playbook_score"]) <= JAB_ROUNDING
               and abs(raw_sum - j["jab_raw_score"]) <= JAB_ROUNDING)
    out = {
        "status": "ok" if matches else "unreliable",
        "review": j["jab_review"], "opinion": j["jab_opinion"], "ml_call": j["jab_ml_call"],
        "ml_call_note": (f"JAB judges a binary call (TRUE POSITIVE when P(TP) >= {jab.ML_THRESHOLD}); the ML verdict uses "
                         f"{C.THRESH_TP} / {C.THRESH_FP} (here {state.get('ml_verdict')})"),
        "evidence_basis": j["jab_evidence_basis"],
        "net_evidence": j["jab_evidence_score"], "playbook_score": j["jab_playbook_score"], "raw_score": j["jab_raw_score"],
        "thresholds": {"decisive_abs_net": jab.DECISIVE, "raw_evidence_cap": jab.RAW_CAP, "ml_call_at_or_above": jab.ML_THRESHOLD},
        "raw_cap_applied": abs(raw_uncapped) > jab.RAW_CAP,
        "reconciliation": {"recomputed_net": _r(net, 2), "matches_jab_result": bool(matches)},
    }
    if not matches:
        out.update(supporting_ml_call=[], contradicting_ml_call=[],
                   reason="the evidence items do not reproduce JAB's reported scores, so they are not shown")
        return out
    call_sign = 1 if j["jab_ml_call"] == "TRUE POSITIVE" else -1
    items = [(w, t, "playbook finding") for w, t in play] + [(w, t, "raw alert field") for w, t in rawev]
    fmt = lambda w, t, src: {"text": t, "weight": _r(w, 2), "points_toward": "real incident" if w > 0 else "false alarm" if w < 0 else "neutral", "source": src}
    out["supporting_ml_call"] = [fmt(*i) for i in sorted(items, key=lambda i: -abs(i[0])) if i[0] * call_sign > 0]
    out["contradicting_ml_call"] = [fmt(*i) for i in sorted(items, key=lambda i: -abs(i[0])) if i[0] * call_sign < 0]
    out["summary"] = (f"JAB review {j['jab_review']}: its own opinion is {j['jab_opinion']} (net evidence {j['jab_evidence_score']:+.2f} "
                      f"from {j['jab_evidence_basis']}; it needs |net| >= {jab.DECISIVE} to commit) against the ML call {j['jab_ml_call']}. "
                      f"{len(out['supporting_ml_call'])} item(s) support the ML call and {len(out['contradicting_ml_call'])} contradict it.")
    return out


# ---------------------------------------------------------------- 3. missing evidence (from JAB's own weight tables)
def _would_add(features, net):
    sign = {"tp": 1, "fp": -1}
    out = []
    for name, (direction, _) in C.SIGNAL_TEXT.items():
        if _absent(features.get(name)):
            out.append((name, "= 1", sign[direction] * jab.SIGNAL_WEIGHT.get(name, 1.0)))
    for name, (op, thr, direction, _) in C.NUMERIC_TEXT.items():
        if _absent(features.get(name)):
            out.append((name, f"{op} {thr}", sign[direction] * jab.NUMERIC_WEIGHT.get(name, 1.0)))
    for (name, level), (direction, _) in C.CATEGORICAL_TEXT.items():
        if _absent(features.get(name)):
            out.append((name, f"= {level}", sign[direction] * jab.CATEGORICAL_WEIGHT.get((name, level), 1.0)))
    out.sort(key=lambda t: (-abs(t[2]), t[0], t[1]))
    return [{"field": n, "condition": c, "jab_weight": _r(w, 2), "points_toward": "real incident" if w > 0 else "false alarm",
             "net_decisive_if_added": None if net is None else bool(abs(net + w) >= jab.DECISIVE)} for n, c, w in out[:N_WOULD_ADD]]


def explain_missing_evidence(state):
    feats, row = state.get("features"), state.get("alert_row")
    if feats is None or row is None:
        return {"status": "skipped", "reason": "the alert was not scored, so evidence coverage was not assessed"}
    j = state.get("jab")
    net = j["jab_evidence_score"] if j else None
    missing = [n for n in C.ENRICH_COLS if _absent(feats.get(n))]
    limits = []
    if state.get("enrichment_coverage") == 0:
        limits.append("No playbook findings were supplied (enrichment coverage 0), so the review rests on raw alert fields.")
    if j and j["jab_evidence_basis"] == "raw alert fields only":
        limits.append(f"Raw alert evidence is capped at +/-{jab.RAW_CAP} by JAB's rules and is deliberately weaker than playbook findings.")
    if j and j["jab_review"] == "INCONCLUSIVE":
        limits.append(f"JAB net evidence {net:+.2f} is below the +/-{jab.DECISIVE} needed to judge the ML call.")
    if state.get("guardrail_applied"):
        limits.append("The no-auto-close guardrail applied: a FALSE POSITIVE verdict was turned into NEEDS REVIEW because no playbook evidence exists.")
    if state.get("validation_warnings"):
        limits.append("Input warnings: " + "; ".join(state["validation_warnings"]))
    return {
        "status": "ok",
        "enrichment_coverage": _r(state.get("enrichment_coverage"), 2),
        "playbook_fields_total": len(C.ENRICH_COLS), "playbook_fields_missing": len(missing), "missing_fields": missing,
        "shortfall_to_decisive": _r(max(0.0, jab.DECISIVE - abs(net)), 2) if j and j["jab_review"] == "INCONCLUSIVE" else None,
        "findings_that_would_add_weight": _would_add(feats, net),
        "limits_on_a_confident_conclusion": limits,
    }


# ---------------------------------------------------------------- 4. routing explanation
def explain_routing(state, destination, router_destination, required, required_reason):
    err, j = state.get("error"), state.get("jab") or {}
    label = j.get("jab_review")
    if err:
        code = err["code"]
        reason = (f"The review could not be completed at stage '{err['stage']}' ({err['code']}), so the alert goes to a human analyst. "
                  "No automatic conclusion was made.")
    elif label == "INCONCLUSIVE":
        code = "JAB_INCONCLUSIVE"
        reason = (f"JAB net evidence {j['jab_evidence_score']:+.2f} is below the +/-{jab.DECISIVE} needed to judge the ML call, so the "
                  "alert goes to a human analyst. The ML verdict is unchanged.")
    elif label in ("CORRECT", "INCORRECT"):
        code = "JAB_CONCLUSIVE"
        reason = (f"JAB reached a conclusive result ({label}: net {j['jab_evidence_score']:+.2f}, opinion {j['jab_opinion']}, "
                  f"ML call {j['jab_ml_call']}), so the review result is prepared.")
    else:
        code, reason = "JAB_UNAVAILABLE", "No usable JAB result was available."
    if required and required_reason == "ML_VERDICT_NEEDS_REVIEW":
        reason += " The ML verdict itself is NEEDS REVIEW, so a human review is still required."
    if not required:
        reason += (" human_review_required = false means this system does not flag the alert for analyst review; it does not "
                   "mean the prediction is correct or the incident is confirmed.")
    consistent = router_destination == destination
    return {
        "status": "ok" if consistent else "unreliable",
        "destination": destination, "router": "route_after_jab",
        "inputs": {"error": err["code"] if err else None, "jab_review": label},
        "reason_code": code, "reason": reason,
        "human_review_required": bool(required), "human_review_reason": required_reason,
        **({} if consistent else {"note": f"route_after_jab chose {router_destination} but the result was prepared for {destination}"}),
    }


# ---------------------------------------------------------------- 5. limitations (each applies for a stated reason)
def _limitations(state, ml, jb):
    out = [{"code": "EXPLAINS_NOT_VALIDATES",
            "text": "These explanations describe how the model and the JAB rules reached their output. They do not show that either is "
                    "correct: the real alerts carry no analyst labels."}]
    if ml.get("status") == "ok":
        out.append({"code": "UNITS_LOG_ODDS", "text": "Contributions are in log-odds, not percentage points; use their sign and rank, not their size, as a guide."})
        out.append({"code": "BASELINE_FROM_TRAINING_DATA", "text": ml["baseline_note"][0].upper() + ml["baseline_note"][1:] + "."})
        if ml["missing_inputs"]["count"]:
            out.append({"code": "MISSING_INPUTS_MOVE_SCORE", "text": f"{ml['missing_inputs']['share_of_total_abs']:.0%} of the model's total movement came from "
                        "inputs the alert did not contain; absence is not evidence."})
        if len(ml["groups"]["timing"]["members"]) >= 2:
            out.append({"code": "CORRELATED_FEATURES", "text": "Timing features (hour, off-hours, weekday, weekend) overlap, so the model splits one fact's credit between them."})
    if ml.get("status") == "unsupported_model":
        out.append({"code": "MODEL_NOT_SUPPORTED", "text": ml["reason"] + "; no per-feature explanation is given."})
    if ml.get("status") == "unreliable":
        out.append({"code": "ML_EXPLANATION_UNRELIABLE", "text": ml["reason"]})
    if jb.get("status") in ("ok", "unreliable"):
        out.append({"code": "JAB_RULES_NOT_VALIDATED", "text": "JAB is a rule-based review defined in jab.py. Its weights have not been validated against labelled "
                    "alerts, and the term 'JAB' was not defined in the original project (see the jab.py header)."})
    if ml.get("status") == "ok" and jb.get("status") == "ok":
        out.append({"code": "MODEL_AND_JAB_DIFFER", "text": "The model and JAB weight evidence differently by design, so their reasons can differ."})
    if state.get("error"):
        out.append({"code": "REVIEW_INCOMPLETE", "text": f"The review stopped at {state['error']['stage']} ({state['error']['code']}); sections that depend on it are skipped."})
    return out


# ---------------------------------------------------------------- 6. assembly (never raises)
def _safe(fn, *args):
    try:
        return fn(*args)
    except Exception as e:
        return {"status": "unavailable", "reason": f"{type(e).__name__}: {e}"}


def build_report(state, destination, router_destination, required, required_reason):
    """Assemble the `xai` result field from the agent state. Each section fails independently and never raises."""
    ml = state.get("xai_ml") or {"status": "skipped", "reason": "the model explanation was not produced (the alert was not scored)"}
    jb = _safe(explain_jab, state)
    me = _safe(explain_missing_evidence, state)
    rt = _safe(explain_routing, state, destination, router_destination, required, required_reason)
    statuses = [s.get("status") for s in (ml, jb, me, rt)]
    overall = ("ok" if all(s == "ok" for s in statuses) else "partial" if "ok" in statuses
               else "unavailable" if any(s in ("unavailable", "unreliable") for s in statuses) else "skipped")
    lim = _safe(_limitations, state, ml, jb)
    return {"schema_version": SCHEMA_VERSION, "status": overall, "ml": ml, "jab": jb, "missing_evidence": me, "routing": rt,
            "limitations": lim if isinstance(lim, list) else []}
