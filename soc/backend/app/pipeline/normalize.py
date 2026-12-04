"""Turn a source record (Rapid7 / replay) into the canonical incident record used by the pipeline.

The canonical field names match the trained model's raw columns (vendor/classifier/config.py RAW_COLS).
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Any

import pandas as pd

CANONICAL_FIELDS = [
    "source_ref", "timestamp", "product", "alert_category", "title", "severity", "description", "affected_user",
    "affected_device", "source_ip", "tenant_id", "incident_id", "mitre_techniques", "investigation_state",
    "recipient_email", "sender_email_domain", "file_name_sha256", "url", "forwarding_target", "client",
]
_ALIASES = {
    "source_ref": ["source_ref", "alert_id", "id", "rrn", "investigation_id"],
    "timestamp": ["timestamp", "created_time", "created", "detected_at", "time"],
    "title": ["title", "name", "rule_name", "alert_title"],
    "description": ["description", "details", "summary", "message"],
    "severity": ["severity", "priority"],
    "product": ["product", "source_product"],
    "alert_category": ["alert_category", "category", "type"],
    "mitre_techniques": ["mitre_techniques", "mitre", "mitre_technique", "techniques"],
    "affected_user": ["affected_user", "user", "username", "user_principal_name"],
    "affected_device": ["affected_device", "host", "hostname", "asset", "device"],
    "source_ip": ["source_ip", "src_ip", "ip", "source_address"],
}
_SEVERITY = {"informational": "Low", "info": "Low", "low": "Low", "medium": "Medium", "moderate": "Medium",
             "high": "High", "critical": "Critical", "severe": "Critical"}


def _clean(v: Any) -> Any:
    if v is None:
        return None
    try:
        if pd.isna(v):
            return None
    except (TypeError, ValueError):
        pass
    s = str(v).strip()
    return None if s.lower() in {"", "nan", "none", "null", "nat"} else s


def to_canonical(raw: dict[str, Any], source: str) -> dict[str, Any]:
    low = {str(k).lower(): v for k, v in raw.items()}
    rec: dict[str, Any] = {}
    for field in CANONICAL_FIELDS:
        for key in _ALIASES.get(field, [field]):
            val = _clean(low.get(key))
            if val is not None:
                rec[field] = val
                break
        else:
            rec[field] = None
    if not rec["source_ref"]:
        basis = "|".join(str(rec.get(k) or "") for k in ("title", "description", "timestamp", "source_ip"))
        rec["source_ref"] = "gen-" + hashlib.sha256(basis.encode()).hexdigest()[:16]
    ts = pd.to_datetime(rec.get("timestamp"), utc=True, errors="coerce")
    rec["timestamp"] = (ts.to_pydatetime() if not pd.isna(ts) else datetime.now(timezone.utc)).isoformat()
    sev = str(rec.get("severity") or "Medium").strip().lower()
    rec["severity"] = _SEVERITY.get(sev, "Medium")
    rec["title"] = rec.get("title") or "Untitled incident"
    rec["description"] = rec.get("description") or ""
    rec["product"] = rec.get("product") or ("RAPID7_INSIGHTIDR" if source == "rapid7" else "UNKNOWN")
    rec["source"] = source
    # Enrichment findings supplied by the source (Rapid7 / SOAR / threat intel): flags and scores only.
    from app.vendor.classifier import config as C
    for k in [*C.ENRICH_COLS, "user_role"]:
        v = _clean(low.get(k))
        if v is not None:
            rec[k] = v
    return rec
