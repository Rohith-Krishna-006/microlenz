"""
Classify real SIEM alerts as TRUE POSITIVE / FALSE POSITIVE / NEEDS REVIEW, explain each
verdict, and check the explanation against the alert record (hallucination guard).

Usage:
    python predict.py                                   # data/real_alerts.xlsx -> reports/alert_verdicts.xlsx
    python predict.py --input my_alerts.xlsx --model XGBoost
    python predict.py --enrichment findings.xlsx        # add playbook findings (keyed by alert_id)
    python predict.py --user-directory users.csv        # columns: email, role

Note: a raw SIEM export has none of the playbook enrichment fields (IP reputation, SPF/DKIM,
sandbox verdict, ...). Those alerts are scored on alert type, severity, MITRE, time of day,
entities, file/URL traits only, so many land in NEEDS REVIEW. Feed in enrichment findings
(--enrichment) and the verdicts become much sharper.
"""
import argparse
import json
import sys

import joblib
import numpy as np
import pandas as pd

from . import config as C
from .features import build_features, enrichment_coverage
from .grounding import build_reasoning, check_grounding, collect_evidence


def read_alerts(path):
    """Handles both a clean header row and your export (extra Y/N* marker row on top)."""
    raw = pd.read_excel(path, header=None)
    for i in range(min(5, len(raw))):
        if "alert_id" in raw.iloc[i].astype(str).tolist():
            df = raw.iloc[i + 1:].reset_index(drop=True)
            df.columns = raw.iloc[i].astype(str).tolist()
            return df
    raise ValueError("no 'alert_id' header row found in the first 5 rows")


def read_table(path):
    return pd.read_csv(path) if str(path).lower().endswith(".csv") else pd.read_excel(path)


def load_model(name=None):
    best = C.MODEL_DIR / "best_model.json"
    if name is None:
        if not best.exists():
            sys.exit("No trained model found. Run first:  python train_models.py")
        name = json.load(open(best))["best_model"]
    path = C.MODEL_DIR / f"{name}.joblib"
    if not path.exists():
        sys.exit(f"{path} not found. Run:  python train_models.py  (enable '{name}' in config.ENABLED_MODELS)")
    _warn_if_versions_differ(best)
    return name, joblib.load(path)


def _warn_if_versions_differ(best_json):
    """The .joblib models are pickles: another scikit-learn / xgboost / catboost version can change scores or fail to load."""
    try:
        trained = json.load(open(best_json)).get("training", {}).get("library_versions", {})
        import sklearn, xgboost
        now = {"scikit_learn": sklearn.__version__, "xgboost": xgboost.__version__}
        try:
            import catboost
            now["catboost"] = catboost.__version__
        except ImportError:
            pass
        diff = {k: (trained[k], v) for k, v in now.items() if k in trained and trained[k] != v}
        if diff:
            print("WARNING: library versions differ from the ones the models were trained with "
                  + ", ".join(f"{k} trained {a} / installed {b}" for k, (a, b) in diff.items())
                  + ". Scores can shift or loading can fail: pip install the trained versions, or run train_models.py again.",
                  file=sys.stderr)
    except Exception:
        pass


def score(df, model):
    """Probabilities + verdicts (with the no-evidence guardrail applied)."""
    X = build_features(df)
    p = model.predict_proba(X)[:, 1]
    cov = enrichment_coverage(df).to_numpy()
    verdict = np.where(p >= C.THRESH_TP, "TRUE POSITIVE", np.where(p <= C.THRESH_FP, "FALSE POSITIVE", "NEEDS REVIEW"))
    guard = np.zeros(len(p), dtype=bool)
    if C.NO_AUTO_CLOSE_WITHOUT_EVIDENCE:
        guard = (verdict == "FALSE POSITIVE") & (cov == 0)
        verdict = np.where(guard, "NEEDS REVIEW", verdict)
    return dict(X=X, p=p, verdict=verdict, guard=guard, cov=cov)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", default=str(C.REAL_ALERTS_XLSX))
    ap.add_argument("--output", default=str(C.REPORT_DIR / "alert_verdicts.xlsx"))
    ap.add_argument("--model", help="XGBoost | RandomForest | CatBoost (default: best from training)")
    ap.add_argument("--enrichment")
    ap.add_argument("--user-directory")
    ap.add_argument("--jab", action="store_true", help="also add JAB review columns (see jab.py)")
    a = ap.parse_args()

    name, model = load_model(a.model)
    df = read_alerts(a.input)
    df["alert_id"] = df["alert_id"].astype(str)

    if a.enrichment:
        enr = read_table(a.enrichment).drop_duplicates("alert_id")
        enr["alert_id"] = enr["alert_id"].astype(str)
        df = df.drop(columns=[c for c in enr.columns if c != "alert_id" and c in df.columns]).merge(enr, on="alert_id", how="left")
    if a.user_directory:
        d = read_table(a.user_directory).set_index("email")["role"].to_dict()
        who = df["affected_user"].fillna(df["recipient_email"])
        df["user_role"] = who.map(d).fillna(np.where(who.isna(), "none", "unknown"))

    s = score(df, model)
    p, verdict, cov = s["p"], s["verdict"], s["cov"]

    reasoning, status, issues, notes = [], [], [], []
    jab_rows = []
    for i in range(len(df)):
        raw_row, feat_row = df.iloc[i].to_dict(), s["X"].iloc[i].to_dict()
        text = build_reasoning(str(df["title"].iloc[i]), verdict[i], float(p[i]), collect_evidence(raw_row, feat_row),
                               cov[i], guardrail=bool(s["guard"][i]))
        chk = check_grounding(text, raw_row, feat_row, verdict[i], float(p[i]))
        if a.jab:
            import jab
            jab_rows.append(jab.review(raw_row, feat_row, float(p[i]), verdict[i]))
        reasoning.append(text)
        status.append(chk["status"])
        issues.append("; ".join(chk["issues"]))
        notes.append(f"Auto-close blocked: no playbook evidence (P(TP)={p[i]:.2f})" if s["guard"][i] else "")

    out = pd.DataFrame({
        "alert_id": df["alert_id"], "timestamp": df["timestamp"], "title": df["title"], "severity": df["severity"],
        "product": df["product"], "verdict": verdict,
        "p_true_positive": p.round(3), "confidence": np.maximum(p, 1 - p).round(3),
        "enrichment_coverage": cov.round(2),
        "evidence_level": np.where(cov == 0, "LOW - raw alert only", "enriched"),
        "reasoning": reasoning, "grounding_status": status, "grounding_issues": issues, "guardrail_note": notes,
    })
    if a.jab:
        out = pd.concat([out, pd.DataFrame(jab_rows, index=out.index)], axis=1)
    out = out.sort_values(["verdict", "p_true_positive"], ascending=[True, False])

    summary = out.groupby(["title", "verdict"]).size().unstack(fill_value=0)
    summary["mean_p_tp"] = out.groupby("title")["p_true_positive"].mean().round(3)
    C.REPORT_DIR.mkdir(exist_ok=True)
    with pd.ExcelWriter(a.output) as xw:
        out.to_excel(xw, sheet_name="Verdicts", index=False)
        summary.to_excel(xw, sheet_name="Summary_by_alert_type")
        pd.DataFrame({"model": [name], "TP_threshold": [C.THRESH_TP], "FP_threshold": [C.THRESH_FP],
                      "no_auto_close_without_evidence": [C.NO_AUTO_CLOSE_WITHOUT_EVIDENCE]}).to_excel(xw, sheet_name="Run_info", index=False)
    print(f"model: {name} | alerts: {len(out)}")
    print(out["verdict"].value_counts().to_string())
    print(f"grounding check on explanations: {(out['grounding_status'] == 'PASS').sum()} PASS / {(out['grounding_status'] == 'FAIL').sum()} FAIL")
    if s["guard"].any():
        print(f"guardrail: {int(s['guard'].sum())} would-be FALSE POSITIVE alerts sent to NEEDS REVIEW (no playbook evidence)")
    if a.jab:
        print("JAB review: " + ", ".join(f"{k} {n}" for k, n in out["jab_review"].value_counts().items()))
    print(f"-> {a.output}")


if __name__ == "__main__":
    main()