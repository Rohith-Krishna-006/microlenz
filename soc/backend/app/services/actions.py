"""Analyst actions. Each one updates the incident, writes ticket history and an audit entry, and publishes a
live event. Resolving records the FINAL verdict (what the overview counts) and adds the incident to the RAG
history (masked), so the next similar incident has a precedent.
"""
from __future__ import annotations

from datetime import datetime, timezone

from fastapi import HTTPException, status
from sqlalchemy import select

from app.core.security import User
from app.db.base import incident_session
from app.db.models import HistoricalCase, Incident, Playbook, TicketEvent, VerdictEvent
from app.privacy.registry import get_registry
from app.privacy.tokenizer import mask_free_text
from app.services.restricted_writes import workflow_write
from app.services.access import require_access, can_access, require_idle_pipeline
from app.services.tenant_access import require_member, is_member, active_tenant_for_incident
from app.services.tenant_knowledge import ORIGIN, scoped
from app.privacy.tokenizer import TOKEN_RE
from app.core.config import get_settings
from app.services.live import get_bus

VERDICTS = {"TP": "True Positive", "FP": "False Positive"}


async def _load(s, incident_id: str, user: User) -> Incident:
    inc = (await s.execute(select(Incident).where(Incident.id == incident_id).with_for_update())).scalar_one_or_none()
    if inc is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Incident not found")
    require_access(inc, user)
    await require_member(s, inc.id, user.oid)
    return inc


def _require_open(inc: Incident) -> None:
    if inc.status == "Resolved":
        raise HTTPException(status.HTTP_409_CONFLICT, "Incident is already resolved")


async def _finish(incident_id: str, user: User, action: str, verdict_changed: bool = False) -> None:
    await get_bus().publish("incident.updated", {"id": incident_id})
    # Global overview generation is intentionally disabled; scoped counts are computed by the API.


async def claim(incident_id: str, user: User) -> None:
    async with workflow_write(user, Incident, incident_id, "Incidents", "Claimed incident") as s:
        inc = await _load(s, incident_id, user)
        _require_open(inc)
        if inc.owner_oid != user.oid:
            raise HTTPException(403, "Only the assigned owner can claim")
        inc.owner_oid, inc.owner_name, inc.assigned_at = user.oid, user.name, datetime.now(timezone.utc)
        if inc.status == "New":
            inc.status = "In Progress"
        s.add(TicketEvent(incident_id=incident_id, actor_oid=user.oid, actor_name=user.name, text=f"Claimed by {user.name}"))
    await _finish(incident_id, user, "Claimed incident")


async def transfer(incident_id: str, user: User, to_name: str, to_oid: str | None, note: str) -> None:
    if not user.has(get_settings().role_lead):
        raise HTTPException(403, "Lead role required for transfer")
    from app.services.assignment import load_roster
    target = next((a for a in load_roster() if a.oid and a.oid == to_oid), None)
    if target is None:
        raise HTTPException(422, "Select an active analyst by ID")
    to_name = target.name
    if not note.strip():
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "A handoff note is required")
    async with workflow_write(user, Incident, incident_id, "Incidents", "Transferred incident") as s:
        inc = await _load(s, incident_id, user)
        _require_open(inc)
        await require_member(s, inc.id, to_oid)
        inc.owner_oid, inc.owner_name, inc.assigned_at = to_oid, to_name, datetime.now(timezone.utc)
        s.add(TicketEvent(incident_id=incident_id, actor_oid=user.oid, actor_name=user.name,
                          text=f"Transferred to {to_name}: {note.strip()}"))
    await _finish(incident_id, user, "Transferred incident")


async def escalate(incident_id: str, user: User, to_role: str, to_email: str | None, to_name: str | None,
                   urgency: str, reason: str) -> None:
    from app.services.assignment import find_person
    if not reason.strip():
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "A reason is required")
    person = find_person(to_role, to_email, to_name)
    if person is None or not person.oid:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY,
                            f"Choose an active {to_role} from the directory (config/analysts.yml)")
    s_cfg = get_settings()
    if to_role == "Lead" and not user.has(s_cfg.role_sme, s_cfg.role_lead):
        raise HTTPException(403, "SME or lead role required")
    now = datetime.now(timezone.utc)
    hm = now.hour * 60 + now.minute
    label = f"{person.name} ({to_role})"
    async with workflow_write(user, Incident, incident_id, "Incidents", f"Escalated incident to {to_role}") as s:
        inc = await _load(s, incident_id, user)
        _require_open(inc)
        await require_member(s, inc.id, person.oid)
        inc.escalated_to, inc.status = label, "Pending SME Review"
        inc.escalation = {"by": user.name, "by_oid": user.oid, "to": label, "to_role": to_role, "to_name": person.name,
                          "to_email": person.email, "to_oid": person.oid or None, "urg": urgency,
                          "reason": reason.strip(), "ek": "aw", "st": f"Escalated – Awaiting {to_role} Review",
                          "t": hm, "at": now.isoformat(),
                          "lu": {"t": hm, "by": user.name, "cm": "Escalation submitted for review.", "act": ""}}
        s.add(TicketEvent(incident_id=incident_id, actor_oid=user.oid, actor_name=user.name,
                          text=f"Escalated to {label} <{person.email}> ({urgency}): {reason.strip()}"))
    await _finish(incident_id, user, f"Escalated incident to {to_role}")
    from app.services.live import get_bus
    await get_bus().publish("incident.escalated", {"id": incident_id, "to_role": to_role, "to_email": person.email})


async def escalations_for(user: User) -> list[str]:
    """Incident ids escalated to this SME / lead (for their page)."""
    from app.services.assignment import Analyst
    from app.db.base import get_stores
    query = select(Incident).where(Incident.escalation.isnot(None))
    restricted = get_stores().restricted_reads
    if restricted is not None:
        from app.services.restricted_incidents import member_incidents
        rows = await member_incidents(restricted, user, query)
    else:
        async with incident_session() as s:
            rows = (await s.execute(query)).scalars().all()
            rows = [r for r in rows if await is_member(s, r.id, user.oid)]
    out = []
    for r in rows:
        e = r.escalation or {}
        target = Analyst(e.get("to_name") or "", e.get("to_oid") or "", e.get("to_email") or "")
        if target.matches(user) and can_access(r, user):
            out.append(r.id)
    return out


async def reopen(incident_id: str, user: User, reason: str) -> None:
    """Analyst overrides an auto-closed False Positive: the incident goes back to work and the disagreement is
    recorded as model feedback (verdict event 'analyst_reopen')."""
    if len(reason.strip()) < 5:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "Say why the auto-close looks wrong")
    now = datetime.now(timezone.utc)
    async with workflow_write(user, Incident, incident_id, "Incidents", "Reopened auto-closed incident (model feedback)") as s:
        inc = await _load(s, incident_id, user)
        if not inc.auto_closed:
            raise HTTPException(status.HTTP_409_CONFLICT, "Only incidents auto-closed by the system can be reopened")
        inc.auto_closed, inc.final_verdict, inc.final_at, inc.final_by_oid = False, None, None, None
        inc.status = "In Progress"
        if not inc.owner_name:
            inc.owner_oid, inc.owner_name, inc.assigned_at = user.oid, user.name, now
        s.add(VerdictEvent(incident_id=incident_id, stage="analyst_reopen", verdict="NR"))
        s.add(TicketEvent(incident_id=incident_id, actor_oid=user.oid, actor_name=user.name,
                          text=f"Auto-close overridden by {user.name}: reopened for investigation. Reason: {reason.strip()}"))
    await _finish(incident_id, user, "Reopened auto-closed incident (model feedback)", verdict_changed=True)


async def add_note(incident_id: str, user: User, text: str) -> None:
    if not text.strip():
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "A note is required")
    async with workflow_write(user, Incident, incident_id, "Incidents", "Added analyst note") as s:
        await _load(s, incident_id, user)
        s.add(TicketEvent(incident_id=incident_id, actor_oid=user.oid, actor_name=user.name, kind="note", text=text.strip()))
    await _finish(incident_id, user, "Added analyst note")


async def resolve(incident_id: str, user: User, verdict: str, notes: str, stage: str = "analyst") -> None:
    if verdict not in VERDICTS:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "Select a final classification (TP or FP)")
    if not notes.strip():
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "A note is required. Say what evidence supports your decision.")
    now = datetime.now(timezone.utc)
    async with workflow_write(user, Incident, incident_id, "Incidents", f"Resolved incident as {VERDICTS[verdict]}") as s:
        inc = await _load(s, incident_id, user)
        _require_open(inc)
        require_idle_pipeline(inc)
        if inc.escalation and not user.has(get_settings().role_sme, get_settings().role_lead):
            raise HTTPException(403, "Escalated incident requires reviewer")
        stage = "sme" if user.has(get_settings().role_sme, get_settings().role_lead) else "analyst"
        inc.final_verdict, inc.final_at, inc.final_by_oid, inc.status = verdict, now, user.oid, "Resolved"
        s.add(VerdictEvent(incident_id=incident_id, stage=stage, verdict=verdict, at=now, actor_oid=user.oid))
        s.add(TicketEvent(incident_id=incident_id, actor_oid=user.oid, actor_name=user.name,
                          text=f"Resolved as {VERDICTS[verdict]}: {notes.strip()}"))
        # New scoped knowledge uses a separate ID; never promote legacy rows or copy analyst notes.
        tenant_id = await active_tenant_for_incident(s, incident_id)
        if tenant_id is None:
            raise HTTPException(404, "Incident not found")
        case_id = f"HC-T1-{incident_id}"
        old = await s.get(HistoricalCase, case_id)
        if old is not None and (await s.execute(scoped(HistoricalCase, tenant_id).where(HistoricalCase.id == case_id))).scalar_one_or_none() is None:
            raise HTTPException(409, "Knowledge provenance conflict")
        if inc.masking_status == "ok":
            await s.merge(HistoricalCase(id=case_id, tenant_id=tenant_id, title=TOKEN_RE.sub("[entity]", inc.title),
                summary="Tenant incident resolved by an authorized reviewer.", steps_followed=[],
                verdict=verdict, playbook_id=None, outcome=f"Resolved as {VERDICTS[verdict]}.", origin=ORIGIN))
    await _finish(incident_id, user, f"Resolved incident as {VERDICTS[verdict]}", verdict_changed=True)


async def approve_playbook(playbook_id: str, user: User) -> None:
    async with workflow_write(user, Playbook, playbook_id, "Playbooks", "Approved generated playbook") as s:
        pb = (await s.execute(select(Playbook).where(Playbook.id == playbook_id))).scalar_one_or_none()
        if pb is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Playbook not found")
        if not user.has(get_settings().role_sme, get_settings().role_lead):
            raise HTTPException(403, "Reviewer role required")
        if pb.created_from_incident:
            await _load(s, pb.created_from_incident, user)
            tenant_id = await active_tenant_for_incident(s, pb.created_from_incident)
            if tenant_id is None or (await s.execute(scoped(Playbook, tenant_id).where(Playbook.id == pb.id))).scalar_one_or_none() is None:
                raise HTTPException(404, "Playbook not found")
        else:
            raise HTTPException(403, "Shared playbook approval unavailable")
        pb.status, pb.approved_by_oid = "approved", user.oid
