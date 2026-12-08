"""Enrichment: fill in the playbook checks the classifier was trained on, before it scores the incident.

The model weighs ~31 enrichment fields (IP reputation, anonymiser, "user clicked", "suspicious activity after
sign-in", similar incidents in 30 days ...). Without them it stays in NEEDS REVIEW by design. Sources, in priority:

  1. provided  - values already in the incident record (Rapid7 / SOAR / analyst). Never overwritten.
  2. intel     - threat-intel lookups (optional, need API keys). Only PUBLIC indicators (external IPs) are sent.
  3. history   - our own incident store (similar incidents in the last 30 days).
  4. text      - clear, explicit statements in the incident text ("clicked the link", "then a successful sign-in").
                 Conservative: a field is set only when the text says it outright.

Runs in the trusted zone on the raw record. Findings are labels + values only (no personal data), so they can
be shown to the analyst and passed to the LLM.
"""
from __future__ import annotations

import ipaddress
import logging
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
from sqlalchemy import func, select, text as sql_text

from app.core.config import get_settings

log = logging.getLogger(__name__)

# field -> (pattern, human label). Set to 1 only when the text states it explicitly.
TEXT_RULES: list[tuple[str, re.Pattern, str]] = [
    ("executed_or_opened", re.compile(r"(?i)\b(clicked|opened|executed|ran|launched|enabled (the )?macros?|downloaded and (ran|opened))\b"),
     "the user opened, clicked or ran the content"),
    ("post_activity_suspicious", re.compile(
        r"(?i)(then|followed by|after\b.{0,40}?)\s*(a\s+)?success(ful)?\s+(sign-?in|log ?in|logon|authentication)"),
     "a successful sign-in followed the suspicious activity"),
    ("new_location_for_user", re.compile(
        r"(?i)impossible travel|new (country|location)|unfamiliar location|signed in from .{0,60}?later from"),
     "sign-in from a new location for this user"),
    ("c2_traffic_observed", re.compile(r"(?i)\b(beacon(ing)?|c2 traffic|command[- ]and[- ]control)\b"),
     "command-and-control traffic was observed"),
    ("lateral_movement_observed", re.compile(r"(?i)\b(lateral movement|psexec|wmiexec|pass[- ]the[- ](hash|ticket))\b"),
     "lateral movement was observed"),
    ("exploit_confirmed", re.compile(r"(?i)\bexploit(ation)? (was )?(confirmed|succeeded|successful)\b"),
     "exploitation was confirmed"),
    ("sensitive_data_involved", re.compile(
        r"(?i)\b(payroll|customer data|personal data|cardholder|patient records?|mass export|confidential)\b"),
     "sensitive data is involved"),
    ("forwarding_external_unknown", re.compile(r"(?i)forward\w*\b.{0,40}\bexternal"),
     "mail is forwarded to an unknown external address"),
    ("zap_quarantined_before_click", re.compile(r"(?i)quarantined before"),
     "the message was quarantined before any click"),
]

LABELS = {
    "ip_reputation_score": "IP reputation risk score {v}/100",
    "ip_is_anonymizer": "source IP is a Tor / anonymiser exit",
    "ip_seen_before_for_user": "source IP was seen before for this user",
    "new_location_for_user": "sign-in from a new location for this user",
    "post_activity_suspicious": "suspicious activity after the sign-in",
    "user_travels_for_work": "the user travels for work",
    "forwarding_external_unknown": "mail forwarded to an unknown external address",
    "forwarding_deletes_original": "the forwarding rule deletes the original",
    "forwarding_keyword_targeted": "the forwarding rule targets keywords",
    "sender_first_time": "first e-mail ever from this sender",
    "sender_mismatch_return_path": "sender and return-path do not match",
    "zap_quarantined_before_click": "the message was quarantined before any click",
    "file_signed_trusted": "the file is signed by a trusted publisher",
    "executed_or_opened": "the user opened, clicked or ran the content",
    "followon_activity": "follow-on activity was seen",
    "c2_traffic_observed": "command-and-control traffic was observed",
    "exploit_confirmed": "exploitation was confirmed",
    "asset_exploitable": "the asset is exploitable",
    "sensitive_data_involved": "sensitive data is involved",
    "user_departing": "the user is leaving the company",
    "lateral_movement_observed": "lateral movement was observed",
    "broad_permissions": "the account has broad permissions",
    "campaign_linked": "linked to a known campaign",
    "email_auth_fail_count": "{v} e-mail authentication check(s) failed (SPF/DKIM/DMARC)",
    "sender_domain_age_days": "sender domain is {v} day(s) old",
    "block_delay_seconds": "blocked after {v} second(s)",
    "prior_similar_alerts_30d": "{v} similar incident(s) in the last 30 days",
    "recipients_count": "{v} recipient(s)",
    "activity_volume_zscore": "activity volume z-score {v}",
    "sandbox_verdict": "sandbox verdict: {v}",
    "file_hash_reputation": "file hash reputation: {v}",
}
_NEGATED = {k: "not " for k in ("ip_seen_before_for_user", "user_travels_for_work", "ip_is_anonymizer",
                                "post_activity_suspicious", "executed_or_opened", "file_signed_trusted")}


def label_for(name: str, value: Any) -> str:
    tpl = LABELS.get(name, name.replace("_", " "))
    if "{v}" in tpl:
        return tpl.format(v=value)
    if str(value) in ("0", "0.0", "False", "false") and name in _NEGATED:
        return "NOT: " + tpl
    return tpl


@dataclass
class Enrichment:
    values: dict[str, Any] = field(default_factory=dict)
    findings: list[dict[str, Any]] = field(default_factory=list)  # {field, value, label, source}

    @property
    def verified(self) -> set[str]:
        """Fields from real checks (source record or threat intel) - the only ones that may allow auto-close."""
        return {f["field"] for f in self.findings if f["source"] not in ("incident text", "incident history")}

    def add(self, name: str, value: Any, label: str, source: str) -> None:
        if name in self.values:
            return
        self.values[name] = value
        self.findings.append({"field": name, "value": value, "label": label, "source": source})


def _is_public_ip(v: str | None) -> bool:
    try:
        ip = ipaddress.ip_address(str(v).strip())
    except ValueError:
        return False
    return ip.is_global


async def _intel(e: Enrichment, record: dict[str, Any]) -> None:
    s = get_settings()
    ip = record.get("source_ip")
    if not (s.abuseipdb_api_key and _is_public_ip(ip)):
        return
    try:
        async with httpx.AsyncClient(timeout=8) as c:
            r = await c.get("https://api.abuseipdb.com/api/v2/check", params={"ipAddress": ip, "maxAgeInDays": 90},
                            headers={"Key": s.abuseipdb_api_key, "Accept": "application/json"})
            r.raise_for_status()
            d = r.json().get("data", {})
        score_v, tor = int(d.get("abuseConfidenceScore", 0)), int(bool(d.get("isTor")))
        e.add("ip_reputation_score", score_v, label_for("ip_reputation_score", score_v), "AbuseIPDB")
        e.add("ip_is_anonymizer", tor, label_for("ip_is_anonymizer", tor), "AbuseIPDB")
    except Exception as exc:  # intel is best-effort; never blocks the pipeline
        log.warning("IP reputation lookup failed: %s", exc)


async def _history(e: Enrichment, masked_title: str, tenant_id=None) -> None:
    if tenant_id is None:
        return
    from app.db.base import incident_session
    from app.db.models import Incident
    since = datetime.now(timezone.utc) - timedelta(days=30)
    async with incident_session() as s:
        n = (await s.execute(select(func.count()).select_from(Incident)
                             .where(Incident.title == masked_title, Incident.received_at >= since,
                                    sql_text("incidents.tenant_id = :tenant AND EXISTS (SELECT 1 FROM public.soc_tenants t WHERE t.id = incidents.tenant_id AND t.active)").bindparams(tenant=tenant_id)))).scalar() or 0
    if n:  # zero only means "no history yet" (e.g. a new deployment) - not evidence of a false alarm
        e.add("prior_similar_alerts_30d", int(n), label_for("prior_similar_alerts_30d", int(n)), "incident history")


async def enrich(record: dict[str, Any], masked_title: str, tenant_id=None) -> Enrichment:
    from app.vendor.classifier import config as C
    e = Enrichment()
    for name in C.ENRICH_COLS:  # 1. provided by the source
        if record.get(name) not in (None, ""):
            e.add(name, record[name], label_for(name, record[name]), "source record")
    await _intel(e, record)  # 2. threat intel (optional)
    await _history(e, masked_title, tenant_id)  # 3. tenant history
    text = f"{record.get('title') or ''}. {record.get('description') or ''}"
    for name, rx, label in TEXT_RULES:  # 4. explicit statements in the text
        if rx.search(text):
            e.add(name, 1, label, "incident text")
    return e
