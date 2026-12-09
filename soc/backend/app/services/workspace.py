"""Analyst workspace view: incidents in the shape the front end uses, UNMASKED for the authorised analyst.

Stored data stays masked; the vault values are substituted only here, in the response to an authenticated
analyst. Field names follow the front end's Incident type (src/types/domain.ts).
"""
from __future__ import annotations

from datetime import datetime, timezone
from zoneinfo import ZoneInfo

from sqlalchemy import select
from sqlalchemy.orm import selectinload

from app.core.config import get_settings
from app.db.base import incident_session, get_stores
from app.db.models import Analysis, HistoricalCase, Incident, Playbook, VaultEntry
from app.privacy.tokenizer import TOKEN_RE, detokenize
from app.services import vault as vault_svc
from app.services.access import can_access
from app.services.tenant_access import is_member, active_tenant_for_incident
from app.services.tenant_knowledge import visible_analysis

SIEM = {"rapid7": ("rapid7", "Rapid7 InsightIDR"), "replay": ("rapid7", "Rapid7 InsightIDR")}
_KIND_GROUP = {"USER": "Account", "EMAIL": "Account", "PERSON": "Account", "HOST": "Device", "MAC": "Device",
               "DEVICE": "Device", "IP": "Network", "URL": "Network", "DOMAIN": "Network", "URLPATH": "Network"}
_KIND_LABEL = {"USER": "Username", "EMAIL": "Email", "PERSON": "Name", "HOST": "Hostname", "MAC": "MAC address",
               "DEVICE": "Device ID", "IP": "IP address", "URL": "URL", "DOMAIN": "Domain", "URLPATH": "URL path"}
_HINT_LABEL = {"internal": "Internal", "external": "External", "admin": "Privileged / admin", "service": "Service account",
               "server": "Server", "workstation": "Workstation"}


def _minutes(d: datetime | None) -> int:
    if d is None:
        return 0
    tz = ZoneInfo(get_settings().timezone)
    local = (d if d.tzinfo else d.replace(tzinfo=timezone.utc)).astimezone(tz)
    return local.hour * 60 + local.minute


def _ms(d: datetime | None) -> int | None:
    if d is None:
        return None
    return int((d if d.tzinfo else d.replace(tzinfo=timezone.utc)).timestamp() * 1000)


async def _restricted_view(s, incident, detail=False):
    from app.privacy.crypto import decrypt
    entries = list((await s.execute(select(VaultEntry).where(
        VaultEntry.incident_id == incident.id))).scalars().all())
    vault = {e.token: decrypt(e.value_encrypted) for e in entries}
    analysis = await visible_analysis(s, incident.id, incident.tenant_id)
    return _to_view(incident, vault, entries, {}, detail=detail, analysis=analysis)


async def list_incidents(user, limit: int = 500) -> list[dict]:
    restricted = get_stores().restricted_reads
    if restricted is not None:
        from app.services.restricted_incidents import member_incidents
        query = select(Incident).options(selectinload(Incident.events)).order_by(Incident.received_at.desc(), Incident.id).limit(limit)
        rows = await member_incidents(restricted, user, query, project=_restricted_view)
        return sorted(rows, key=lambda r: (-(r['receivedAt'] or 0), r['id']))[:limit]
    async with incident_session() as s:
        rows = list((await s.execute(
            select(Incident).options(selectinload(Incident.events))
            .order_by(Incident.received_at.desc()).limit(limit))).scalars())
        rows = [r for r in rows if can_access(r, user) and await is_member(s, r.id, user.oid)]
        analyses = {r.id: await visible_analysis(s, r.id, await active_tenant_for_incident(s, r.id)) for r in rows}
    vaults = await vault_svc.load([r.id for r in rows])
    entries = {r.id: await vault_svc.entries(r.id) for r in rows}
    pbs = {}  # Unclassified global knowledge is withheld pending provenance review.
    return [_to_view(r, vaults.get(r.id, {}), entries[r.id], pbs, analysis=analyses[r.id]) for r in rows]


async def get_incident(incident_id: str, user) -> dict | None:
    restricted = get_stores().restricted_reads
    if restricted is not None:
        from app.services.restricted_incidents import member_incidents
        query = select(Incident).options(selectinload(Incident.events)).where(Incident.id == incident_id)
        async def detail(s, incident):
            return await _restricted_view(s, incident, detail=True)
        rows = await member_incidents(restricted, user, query, project=detail)
        return rows[0] if rows else None
    async with incident_session() as s:
        r = (await s.execute(select(Incident).options(selectinload(Incident.events))
                             .where(Incident.id == incident_id))).scalar_one_or_none()
        if r is None or not can_access(r, user) or not await is_member(s, r.id, user.oid):
            return None
        analysis = await visible_analysis(s, r.id, await active_tenant_for_incident(s, r.id))
    vaults = await vault_svc.load([r.id])
    pbs = {}  # Unclassified global knowledge is withheld pending provenance review.
    return _to_view(r, vaults.get(r.id, {}), await vault_svc.entries(r.id), pbs, detail=True, analysis=analysis)


def _to_view(r: Incident, vault: dict[str, str], entries, pbs: dict[str, Playbook], detail: bool = False, analysis: Analysis | None = None) -> dict:
    llm = (analysis.llm if analysis else {}) or {}
    ml = (analysis.ml if analysis else {}) or {}
    ret = (analysis.retrieval if analysis else {}) or {}
    siem_id, siem_name = SIEM.get(r.source, (r.source, r.source))

    findings = llm.get("key_findings") or []
    ev = [("?" if f.get("strength") == "Unverified" else "") + f["finding"] for f in findings] or \
        [line for line in (ml.get("reasoning") or "").split(". ") if line][:4]
    # Enrichment findings, with where each came from (all checks except "no value")
    for f in ml.get("enrichment") or []:
        if f.get("value") not in (None, ""):
            ev.append(f"Enrichment · {f['label']} (from {f['source']})")
    pb = pbs.get(r.playbook_id or "")
    best_case = (ret.get("cases") or [None])[0]
    view = {
        "id": r.id,
        "d": r.title,
        "cl": r.client_token or "Unknown client",
        "sev": r.severity,
        "v": r.ai_verdict,
        "c": r.ai_confidence,
        "st": r.status,
        "o": r.owner_name,
        "t": _minutes(r.received_at),
        "receivedAt": _ms(r.received_at),
        "raisedAt": _ms(r.raised_at) if r.raised_at else None,
        "mitre": r.mitre or "",
        "assignedAt": _ms(r.assigned_at),
        "fin": r.final_verdict,
        "siemId": siem_id,
        "siemName": siem_name,
        "siemUrl": r.source_url,
        "h": [{"t": _minutes(e.at), "who": e.actor_name, "text": e.text} for e in r.events if e.kind == "history"],
        "au": [{"t": _minutes(e.at), "who": e.actor_name, "text": e.text} for e in r.events if e.kind == "audit"],
        "notes": [{"t": _minutes(e.at), "by": e.actor_name, "text": e.text} for e in r.events if e.kind == "note"],
        "chat": [],
        "sme": None,
        "esc": r.escalated_to,
        "ex": r.escalation,
        "ev": ev,
        "con": llm.get("weakening_evidence") or [],
        "hyp": llm.get("alternative_explanation") or "",
        "why": llm.get("verdict_explanation") or ml.get("reasoning") or "",
        "sim": f"{best_case['id']} · {round(best_case['score'] * 100)}% similar" if best_case else "No similar past incident",
        "pb": "",
        "steps": (pb.steps if pb else None) or llm.get("recommended_steps") or [],
        "um": True,
        "auto": r.auto_closed,
        "closure": ({"reason": "Closed automatically by the system as False Positive; no analyst action required.",
                     "by": "System", "t": _minutes(r.final_at), "src": "ai"} if r.auto_closed else None),
        # Additions served by the backend (the front end prefers these when present)
        "newType": r.is_new_type,
        "playbookStatus": pb.status if pb else None,
        "pipelineStatus": r.pipeline_status,
        "maskingStatus": r.masking_status,
        "analysis": {k: llm.get(k) for k in ("summary", "severity_assessment", "business_impact", "verdict_explanation",
                                            "supporting_evidence", "weakening_evidence", "alternative_explanation",
                                            "what_would_change", "key_findings", "factors", "sir")} if llm else None,
        "model": {"name": ml.get("model"), "pTruePositive": ml.get("p_true_positive"), "verdict": ml.get("verdict"),
                  "guardrail": ml.get("guardrail"), "explanation": ml.get("explanation")} if ml else None,
        "affected": _affected(entries, vault),
    }
    if detail:
        view["retrieval"] = {"playbook": ret.get("playbook"), "cases": ret.get("cases"), "documents": ret.get("documents"),
                             "isNewType": ret.get("is_new_type")}
        view["timings"] = analysis.timings_ms if analysis else {}
    return detokenize(view, vault)


def _affected(entries, vault: dict[str, str]) -> list[dict]:
    """Affected-entity cards for the Overview tab (unmasked for the analyst)."""
    cards: dict[str, dict] = {}
    for e in entries:
        group = _KIND_GROUP.get(e.kind)
        if not group:
            continue
        value = vault.get(e.token)
        if not value:
            continue
        key = f"{group}:{e.token}"
        fields = [[_KIND_LABEL.get(e.kind, e.kind.title()), value]]
        if e.hint:
            fields.append(["Classification", _HINT_LABEL.get(e.hint, e.hint)])
        cards[key] = {"k": group, "n": value, "f": fields}
    order = {"Account": 0, "Device": 1, "Network": 2}
    return sorted(cards.values(), key=lambda c: order.get(c["k"], 9))[:9]


def masked_tokens(text: str) -> list[str]:
    return [m.group(0) for m in TOKEN_RE.finditer(text or "")]
