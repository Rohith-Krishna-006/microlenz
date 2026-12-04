"""
Feature engineering shared by training and prediction.

Two groups of features:
  1. NATIVE  - derived only from the raw SIEM columns (severity, MITRE, time of day, ...)
  2. ENRICH  - playbook investigation findings (IP reputation, SPF/DKIM/DMARC, sandbox...)
               These are NaN when an alert has not been enriched yet.
"""
import re
import ipaddress
import numpy as np
import pandas as pd

from .config import (CATALOG, ENRICH_COLS, BINARY_ENRICH, NUMERIC_ENRICH,
                    CATEGORICAL_ENRICH, RISKY_EXT, SUSPICIOUS_URL_WORDS)

SEVERITY_MAP = {"low": 0, "medium": 1, "high": 2, "critical": 3}
TITLE_TO_KEY = {t.lower(): v["key"] for t, v in CATALOG.items()}

# Description-text flags (keyword rules, see _desc_flags). They let the model use what the alert SAYS,
# which is the only evidence a raw alert has before any playbook enrichment.
DESC_FLAGS = [
    "desc_failed_attempts", "desc_repeated", "desc_success_after", "desc_unusual",
    "desc_compromise_terms", "desc_expected_terms", "desc_blocked_terms",
]

NATIVE_NUM = [
    "severity_num", "hour", "dayofweek", "is_off_hours", "is_weekend",
    "has_user", "has_device", "has_ip", "has_recipient", "has_file", "has_url",
    "ip_is_private", "file_ext_risky", "url_is_ip_host", "url_is_https",
    "url_internal_domain", "url_suspicious_words",
] + DESC_FLAGS
NATIVE_CAT = ["product", "alert_category", "playbook_type", "mitre_techniques", "user_role"]

NUM_COLS = NATIVE_NUM + BINARY_ENRICH + NUMERIC_ENRICH
CAT_COLS = NATIVE_CAT + CATEGORICAL_ENRICH
FEATURE_COLS = NUM_COLS + CAT_COLS


# Documentation / test ranges (RFC 5737) stand for PUBLIC addresses in demos and sample alerts, but Python's
# ipaddress calls them private. Treat them as public so a demo alert is not scored as an internal IP.
_DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]


def _is_private(ip):
    try:
        a = ipaddress.ip_address(str(ip))
    except ValueError:
        return np.nan
    return int(a.is_private and not any(a in n for n in _DOC_NETS))


def _norm_product(v):
    """'Rapid7 InsightIDR' -> 'RAPID7_INSIGHTIDR' (the spelling used in training). Missing stays missing."""
    if pd.isna(v):
        return v
    return re.sub(r"[^A-Z0-9]+", "_", str(v).strip().upper()).strip("_")


_RX = {
    "failed": re.compile(r"\b(?:failed|failures?|unsuccessful|invalid|incorrect|wrong)\b.{0,30}?"
                         r"\b(?:logins?|logons?|sign-?ins?|authentications?|passwords?|attempts?|entries)\b|"
                         r"\bbrute[- ]?force\b", re.I),
    "repeated": re.compile(r"\b(?:multiple|repeated|several|numerous|many|burst|series of|consecutive)\b", re.I),
    "success": re.compile(r"\b(?:successful|succeeded|success|accepted|granted)\b", re.I),
    "success_neg": re.compile(r"\b(?:no|not|without|never)\b\W+(?:\w+\W+){0,2}?(?:successful|succeeded|success)\b", re.I),
    "after": re.compile(r"\b(?:followed by|then|and then|preceded|after|later|ended with|ended in)\b", re.I),
    "unusual": re.compile(r"\b(?:unusual|anomalous|unfamiliar|abnormal|atypical|unexpected|rarely|rare|never\s+(?:seen|signed)|"
                          r"new\s+(?:location|device|country|ip|network)|impossible)\b", re.I),
    "compromise": re.compile(r"\b(?:compromis\w*|takeover|brute[- ]?force|(?:password|credential)\s+(?:spray\w*|stuffing)|"
                             r"stolen|hijack\w*|unauthori[sz]ed|exfiltrat\w*)\b", re.I),
    "expected": re.compile(r"\b(?:expected|known|trusted|approved|authori[sz]ed|scheduled|maintenance|penetration test|pentest|"
                           r"routine|legitimate|familiar|usual|normal|mistyped|typo|vulnerability scanner|security assessment)\b", re.I),
    "blocked": re.compile(r"\b(?:blocked|locked out|locked|lockout|prevented|denied|rejected|mitigated|quarantined)\b", re.I),
}


def _desc_flags(text):
    """Seven 0/1 flags from the description text. Missing description -> all 0."""
    if text is None or (isinstance(text, float) and np.isnan(text)):
        return dict.fromkeys(DESC_FLAGS, 0.0)
    t = str(text)
    has_success = bool(_RX["success"].search(t)) and not _RX["success_neg"].search(t)
    return {
        "desc_failed_attempts": float(bool(_RX["failed"].search(t))),
        "desc_repeated": float(bool(_RX["repeated"].search(t))),
        "desc_success_after": float(has_success and bool(_RX["after"].search(t) or _RX["failed"].search(t))),
        "desc_unusual": float(bool(_RX["unusual"].search(t))),
        "desc_compromise_terms": float(bool(_RX["compromise"].search(t))),
        "desc_expected_terms": float(bool(_RX["expected"].search(t))),
        "desc_blocked_terms": float(bool(_RX["blocked"].search(t))),
    }


def _file_ext(v):
    if pd.isna(v):
        return None
    name = str(v).split(" / ")[0]
    return name.rsplit(".", 1)[-1].lower() if "." in name else None


def _guess_role(row):
    """Fallback when no user directory is available."""
    who = row.get("affected_user")
    if pd.isna(who):
        who = row.get("recipient_email")
    if pd.isna(who):
        return "none"
    local = str(who).split("@")[0].lower()
    if re.search(r"admin|root", local):
        return "privileged_admin"
    if re.search(r"svc|service|bot", local):
        return "service_account"
    return "unknown"


def build_features(df: pd.DataFrame) -> pd.DataFrame:
    """Return a model-ready DataFrame with columns == FEATURE_COLS."""
    d = df.copy()
    ts = pd.to_datetime(d["timestamp"], utc=True, errors="coerce")

    out = pd.DataFrame(index=d.index)
    out["severity_num"] = d["severity"].astype(str).str.lower().map(SEVERITY_MAP)
    out["hour"] = ts.dt.hour
    out["dayofweek"] = ts.dt.day_of_week
    out["is_off_hours"] = ((ts.dt.hour < 7) | (ts.dt.hour >= 19)).astype(float)
    out["is_weekend"] = (ts.dt.day_of_week >= 5).astype(float)

    for col, name in [("affected_user", "has_user"), ("affected_device", "has_device"),
                      ("source_ip", "has_ip"), ("recipient_email", "has_recipient"),
                      ("file_name_sha256", "has_file"), ("url", "has_url")]:
        out[name] = d[col].notna().astype(float) if col in d else 0.0

    out["ip_is_private"] = d["source_ip"].map(_is_private) if "source_ip" in d else np.nan
    ext = d["file_name_sha256"].map(_file_ext) if "file_name_sha256" in d else pd.Series(None, index=d.index)
    # A missing file is 0.0 for one alert and for a batch, on any pandas version. The shipped models were trained and
    # evaluated with 0.0 (it reproduces the metrics recorded in models/best_model.json). The old test "e is None"
    # gave NaN for a single alert but 0.0 inside a mixed batch on pandas 3 (string dtype), and NaN everywhere on pandas 2.
    out["file_ext_risky"] = ext.map(lambda e: float(e in RISKY_EXT) if isinstance(e, str) else 0.0)

    url = d["url"] if "url" in d else pd.Series(np.nan, index=d.index)
    u = url.astype("object").where(url.notna(), None)
    out["url_is_ip_host"] = u.map(lambda x: np.nan if x is None else float(bool(re.match(r"https?://\d+\.\d+\.\d+\.\d+", x))))
    out["url_is_https"] = u.map(lambda x: np.nan if x is None else float(x.startswith("https://")))
    out["url_internal_domain"] = u.map(lambda x: np.nan if x is None else float("ameri.in" in x.split("/")[2]) if x.count("/") >= 2 else np.nan)
    out["url_suspicious_words"] = u.map(lambda x: np.nan if x is None else float(sum(w in x.lower() for w in SUSPICIOUS_URL_WORDS)))

    desc = d["description"] if "description" in d else pd.Series(None, index=d.index, dtype="object")
    flags = pd.DataFrame([_desc_flags(x) for x in desc], index=d.index, columns=DESC_FLAGS)
    for c in DESC_FLAGS:
        out[c] = flags[c]

    out["product"] = d["product"].map(_norm_product)
    out["alert_category"] = d["alert_category"]
    out["playbook_type"] = d["title"].astype(str).str.lower().map(TITLE_TO_KEY).fillna("unknown")
    out["mitre_techniques"] = d["mitre_techniques"]
    out["user_role"] = d["user_role"] if "user_role" in d else d.apply(_guess_role, axis=1)

    for c in NUMERIC_ENRICH + BINARY_ENRICH:
        out[c] = pd.to_numeric(d[c], errors="coerce") if c in d else np.nan
    for c in CATEGORICAL_ENRICH:
        out[c] = d[c] if c in d else np.nan

    for c in NUM_COLS:
        out[c] = out[c].astype(float)
    for c in CAT_COLS:
        out[c] = out[c].astype("object").where(out[c].notna(), "missing").astype(str).astype("object")
    return out[FEATURE_COLS]


def enrichment_coverage(df: pd.DataFrame) -> pd.Series:
    """Share of enrichment fields that are filled in for each alert."""
    cols = [c for c in ENRICH_COLS if c in df.columns]
    if not cols:
        return pd.Series(0.0, index=df.index)
    return df[cols].notna().mean(axis=1)
