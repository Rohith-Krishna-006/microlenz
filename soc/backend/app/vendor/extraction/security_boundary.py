"""Fail-closed validation for downstream SOC processing."""
from __future__ import annotations
import re
from typing import Any

_EMAIL = re.compile(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b")
_IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
_PHONE_CANDIDATE = re.compile(r"(?<!\w)(?:\+?\d[\d().\s-]{7,}\d)(?!\w)")


def _strings(value: Any, path: str = ""):
    if isinstance(value, dict):
        for key, item in value.items():
            # Technical metadata and the masking audit fields are not user-facing text.
            yield from _strings(item, f"{path}.{key}" if path else str(key))
    elif isinstance(value, list):
        for i, item in enumerate(value):
            yield from _strings(item, f"{path}[{i}]")
    elif isinstance(value, str):
        yield path, value


def residual_pii_findings(record: dict) -> list[dict[str, str]]:
    """Conservative residual PII scan; IPv4 addresses are explicitly excluded from phone checks."""
    findings = []
    for field, value in _strings(record):
        if field.startswith("_pii_"):
            continue
        if _EMAIL.search(value):
            findings.append({"field": field, "type": "EMAIL_ADDRESS"})
        # Phone checks are intentionally applied to likely text fields, not IDs/IPs/timestamps.
        leaf = field.rsplit(".", 1)[-1].lower()
        if any(token in leaf for token in ("description", "message", "summary", "comment", "text", "user", "contact", "phone", "email", "owner", "name")):
            without_ips = _IPV4.sub("<IP_ADDRESS>", value)
            for match in _PHONE_CANDIDATE.finditer(without_ips):
                digits = re.sub(r"\D", "", match.group(0))
                if 10 <= len(digits) <= 15:
                    findings.append({"field": field, "type": "PHONE_NUMBER"})
                    break
    return findings


def validate_masked_soc_alert(alert: dict) -> dict:
    """Return alert only if it is a validated masked SOC record; otherwise fail closed."""
    if not isinstance(alert, dict):
        raise TypeError("Downstream SOC input must be a JSON object")
    if str(alert.get("classification", "")).upper() != "SOC":
        raise ValueError("Blocked: only SOC-classified records may enter SOC analysis")
    if alert.get("_pii_masked") is not True:
        raise ValueError("Blocked: record is not marked as PII-masked")
    if alert.get("_pii_masking_status") not in ("success", "legacy_verified"):
        raise ValueError("Blocked: masking status is missing or unsuccessful")
    findings = residual_pii_findings(alert)
    if findings:
        raise ValueError(f"Blocked: possible residual PII detected ({findings[:5]})")
    return alert
