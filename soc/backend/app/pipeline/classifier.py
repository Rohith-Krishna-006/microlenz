"""Model selection stage: the trained TP/FP model (XGBoost by default, chosen by train_models.py).

Features are computed inside the trusted zone from the raw record, so the model only ever receives a
feature vector (flags such as "IP is private", "user looks like an admin") - never the values themselves.
"""
from __future__ import annotations

import re

import logging
from dataclasses import dataclass
from functools import lru_cache
from typing import Any

import numpy as np
import pandas as pd

from app.vendor.classifier import config as C
from app.vendor.classifier import xai
from app.vendor.classifier.features import build_features, enrichment_coverage
from app.vendor.classifier.grounding import build_reasoning, check_grounding, collect_evidence
from app.vendor.classifier.predict import load_model

log = logging.getLogger(__name__)
VERDICT_CODE = {"TRUE POSITIVE": "TP", "FALSE POSITIVE": "FP", "NEEDS REVIEW": "NR"}


@dataclass
class MlResult:
    model: str
    p_true_positive: float
    verdict: str  # TP | FP | NR
    confidence: float
    guardrail: bool
    enrichment_coverage: float
    reasoning: str  # built from the MASKED record, so it only contains tokens
    grounding: dict
    explanation: dict  # TreeSHAP drivers (feature names/labels only)


@lru_cache
def _model():
    name, model = load_model()
    log.info("Loaded classifier model %s", name)
    return name, model


def warm_up() -> None:
    _model()


def score(raw: dict[str, Any], masked: dict[str, Any], verified_fields: set[str] | None = None) -> MlResult:
    """verified_fields: enrichment fields that come from real checks (source record / threat intel). Only these can
    unlock auto-closing a False Positive; facts read from the incident text never do. None = original behaviour."""
    name, model = _model()
    # Raw SIEM fields plus any enrichment findings (from Rapid7, the enrichment stage or an analyst)
    cols = {c: raw.get(c) for c in C.RAW_COLS}
    # Optional columns only when a value exists, so absent ones behave exactly as in the original model code
    # (e.g. user_role missing -> guessed from the account name).
    cols.update({c: raw[c] for c in [*C.ENRICH_COLS, "user_role"] if raw.get(c) not in (None, "")})
    df = pd.DataFrame([cols]).replace({None: np.nan})
    X = build_features(df)
    p = float(model.predict_proba(X)[:, 1][0])
    cov = float(enrichment_coverage(df).to_numpy()[0])
    label = "TRUE POSITIVE" if p >= C.THRESH_TP else "FALSE POSITIVE" if p <= C.THRESH_FP else "NEEDS REVIEW"
    guard = False
    has_evidence = cov > 0 if verified_fields is None else bool(verified_fields)
    if C.NO_AUTO_CLOSE_WITHOUT_EVIDENCE and label == "FALSE POSITIVE" and not has_evidence:
        label, guard = "NEEDS REVIEW", True
    feat = X.iloc[0].to_dict()
    masked_row = {c: masked.get(c) for c in C.RAW_COLS}
    reasoning = build_reasoning(str(masked.get("title")), label, p, collect_evidence(masked_row, feat), cov, guardrail=guard)
    grounding = check_grounding(reasoning, masked_row, feat, label, p)
    expl = xai.explain_ml(model, name, feat, p, label)
    # Feature *values* can echo raw categorical fields; keep labels and contributions only.
    for key in ("drivers_toward_true_positive", "drivers_toward_false_positive"):
        for d in expl.get(key, []):
            d.pop("value", None)
    reasoning = _incident_wording(reasoning)
    expl = _incident_wording(expl)
    return MlResult(name, round(p, 4), VERDICT_CODE[label], round(max(p, 1 - p), 4), guard, round(cov, 2),
                    reasoning, {"status": grounding.get("status"), "issues": grounding.get("issues", [])},
                    _jsonable(expl))


_ALERT_RE = re.compile(r"\b([Aa])lert(s?)\b")


def _incident_wording(o: Any, key: str = "") -> Any:
    """The classifier's texts say "alert"; this product calls them incidents. Feature names (keys) are left alone."""
    if isinstance(o, dict):
        return {k: (v if k == "feature" else _incident_wording(v, k)) for k, v in o.items()}
    if isinstance(o, list):
        return [_incident_wording(v, key) for v in o]
    if isinstance(o, str):
        o = o.replace("No playbook findings were available", "No enrichment findings (playbook checks) were available")
        return _ALERT_RE.sub(lambda m: ("I" if m.group(1) == "A" else "i") + "ncident" + m.group(2), o)
    return o


def _jsonable(o: Any) -> Any:
    if isinstance(o, dict):
        return {k: _jsonable(v) for k, v in o.items()}
    if isinstance(o, (list, tuple)):
        return [_jsonable(v) for v in o]
    if isinstance(o, (np.floating,)):
        return float(o)
    if isinstance(o, (np.integer,)):
        return int(o)
    if isinstance(o, float) and (np.isnan(o) or np.isinf(o)):
        return None
    return o
