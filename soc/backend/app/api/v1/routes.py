"""REST API v1. Every endpoint except /health requires an authenticated user with the right role."""
from __future__ import annotations

import asyncio
import json
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import StreamingResponse
from sqlalchemy import select

from app.core.config import get_settings
from app.core.security import User, require_analyst, require_pipeline, require_sme
from app.db.base import incident_session, get_stores
from app.db.models import AuditLog, Playbook, Incident
from app.services.access import can_access
from app.services.tenant_access import is_member, shared_membership
from app.services.tenant_knowledge import member_playbooks, restricted_member_playbooks
from app.pipeline.orchestrator import process_record
from app.pipeline.sources.base import IncidentSource
from app.schemas.api import (EscalateIn, IngestIn, IngestOut, NoteIn, OverviewOut, PlaybookOut, ReopenIn, ResolveIn, TransferIn,
                             WorkspaceOut)
from app.services.assignment import assigned_notifications, directory
from app.services import actions, overview, workspace
from app.services.live import get_bus

router = APIRouter()


@router.get("/health", tags=["system"])
async def health() -> dict:
    s = get_settings()
    return {"status": "ok", "storage": s.storage_backend, "source": s.source, "llm": f"{s.llm_provider}:{s.anthropic_model if s.llm_provider == 'anthropic' else s.ollama_model}", "analysis_queue_mode": s.analysis_queue_mode,
            "analysis_workers_configured": s.analysis_queue_workers if s.analysis_queue_mode == "redis" else 1}


# ----------------------------------------------------------------------------- analyst workspace
@router.get("/analyst/workspace", response_model=WorkspaceOut, tags=["analyst"])
async def get_workspace(user: User = Depends(require_analyst())) -> WorkspaceOut:
    return WorkspaceOut(incidents=await workspace.list_incidents(user))


@router.get("/analyst/notifications", tags=["analyst"])
async def get_notifications(user: User = Depends(require_analyst())) -> list[dict]:
    """Incidents assigned to this analyst by the round-robin queue (last 24h). Outlook / Teams messages join here
    once Microsoft Graph is connected."""
    return await assigned_notifications(user)


@router.get("/analyst/audit-log", tags=["analyst"])
async def get_audit_log(limit: int = 200, user: User = Depends(require_analyst())) -> list[dict]:
    async with incident_session() as s:
        rows = (await s.execute(select(AuditLog).where(AuditLog.actor_oid == user.oid).order_by(AuditLog.at.desc()).limit(max(1, min(limit, 1000))))).scalars()
        return [{"id": str(r.id), "at": int(r.at.timestamp() * 1000), "actor": r.actor_name, "category": r.category,
                 "action": r.action, "target": r.target, "outcome": r.outcome} for r in rows if r.category == "Incidents" and await is_member(s, r.target, user.oid)]


# ----------------------------------------------------------------------------- incidents
@router.get("/incidents/{incident_id}", tags=["incidents"])
async def get_incident(incident_id: str, user: User = Depends(require_analyst())) -> dict:
    view = await workspace.get_incident(incident_id, user)
    if view is None:
        raise HTTPException(404, "Incident not found")
    return view


@router.post("/incidents/{incident_id}/claim", status_code=204, tags=["incidents"])
async def claim(incident_id: str, user: User = Depends(require_analyst())) -> None:
    await actions.claim(incident_id, user)


@router.post("/incidents/{incident_id}/transfer", status_code=204, tags=["incidents"])
async def transfer(incident_id: str, body: TransferIn, user: User = Depends(require_analyst())) -> None:
    await actions.transfer(incident_id, user, body.to_name, body.to_oid, body.note)


@router.post("/incidents/{incident_id}/escalate", status_code=204, tags=["incidents"])
async def escalate(incident_id: str, body: EscalateIn, user: User = Depends(require_analyst())) -> None:
    await actions.escalate(incident_id, user, body.to_role, body.to_email, body.to_name, body.urgency, body.reason)


@router.post("/incidents/{incident_id}/reopen", status_code=204, tags=["incidents"])
async def reopen(incident_id: str, body: ReopenIn, user: User = Depends(require_analyst())) -> None:
    """Override an auto-closed False Positive (sends it back to work; recorded as model feedback)."""
    await actions.reopen(incident_id, user, body.reason)


@router.get("/directory", tags=["analyst"])
async def get_directory(user: User = Depends(require_analyst())) -> dict:
    """Active analysts (transfer), SMEs and leads (escalation) with name, e-mail and shift."""
    async with incident_session() as s:
        return {section: [person for person in people if await shared_membership(s, user.oid, person["oid"])]
                for section, people in directory().items()}


@router.get("/sme/escalations", tags=["sme"])
async def my_escalations(user: User = Depends(require_sme())) -> list[dict]:
    """Incidents escalated to the signed-in SME or lead - the data for the L2 page (same shape as the workspace)."""
    ids = await actions.escalations_for(user)
    return [v for v in [await workspace.get_incident(i, user) for i in ids] if v]


@router.post("/incidents/{incident_id}/resolve", status_code=204, tags=["incidents"])
async def resolve(incident_id: str, body: ResolveIn, user: User = Depends(require_analyst())) -> None:
    await actions.resolve(incident_id, user, body.verdict, body.notes)


@router.post("/incidents/{incident_id}/notes", status_code=204, tags=["incidents"])
async def add_note(incident_id: str, body: NoteIn, user: User = Depends(require_analyst())) -> None:
    await actions.add_note(incident_id, user, body.text)


# ----------------------------------------------------------------------------- SOC overview (whole team, 24 h)
def _utc(d):
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def _overview_out(snap) -> OverviewOut:
    interval = timedelta(minutes=get_settings().overview_interval_minutes)
    snap.generated_at, snap.slot_start = _utc(snap.generated_at), _utc(snap.slot_start)
    return OverviewOut(at=snap.generated_at, slot=snap.slot_start, next_update=snap.slot_start + interval,
                       window_hours=snap.window_hours, tp=snap.true_positives, fp=snap.false_positives,
                       nw=snap.new_incidents, pend=snap.pending, received=snap.received, lines=snap.lines,
                       manual=snap.manual, generated_by=snap.llm_model)


async def _scoped_overview(user: User, manual: bool) -> OverviewOut:
    now = datetime.now(timezone.utc)
    settings = get_settings()
    since = now - timedelta(hours=settings.overview_window_hours)
    query = select(Incident).where(Incident.received_at >= since)
    restricted = get_stores().restricted_reads
    if restricted is not None:
        from app.services.restricted_incidents import member_incidents
        rows = await member_incidents(restricted, user, query)
    else:
        async with incident_session() as s:
            rows = (await s.execute(query)).scalars().all()
            rows = [r for r in rows if can_access(r, user) and await is_member(s, r.id, user.oid)]
    tp = sum(r.final_verdict == "TP" for r in rows)
    fp = sum(r.final_verdict == "FP" for r in rows)
    nw = sum(r.status == "New" for r in rows)
    pend = sum(r.status != "Resolved" for r in rows)
    return OverviewOut(at=now, slot=now, next_update=now + timedelta(minutes=settings.overview_interval_minutes),
                       window_hours=settings.overview_window_hours, tp=tp, fp=fp, nw=nw, pend=pend,
                       received=len(rows), lines=["Counts cover only incidents you are authorized to access."],
                       manual=manual, generated_by="tenant-scoped-counts")


@router.get("/soc/overview", response_model=OverviewOut, tags=["overview"])
async def get_overview(user: User = Depends(require_analyst())) -> OverviewOut:
    return await _scoped_overview(user, False)


@router.post("/soc/overview/refresh", response_model=OverviewOut, tags=["overview"])
async def refresh_overview(user: User = Depends(require_analyst())) -> OverviewOut:
    return await _scoped_overview(user, True)


# ----------------------------------------------------------------------------- live events (Server-Sent Events)
@router.get("/live/stream", tags=["live"])
async def live_stream(request: Request, user: User = Depends(require_analyst())) -> StreamingResponse:
    async def events():
        stream = get_bus().subscribe().__aiter__()
        pending = None
        try:
            yield "event: ready\ndata: {}\n\n"
            while not await request.is_disconnected():
                if pending is None:
                    pending = asyncio.create_task(stream.__anext__())
                done, _ = await asyncio.wait({pending}, timeout=15)
                if not done:
                    yield ": keep-alive\n\n"
                    continue
                try:
                    msg = pending.result()
                except StopAsyncIteration:
                    break
                finally:
                    pending = None
                try:
                    event = json.loads(msg)
                    if not str(event.get("kind", "")).startswith("incident."):
                        continue
                    incident_id = event.get("data", {}).get("id")
                    if not isinstance(incident_id, str):
                        continue
                    restricted = get_stores().restricted_reads
                    if restricted is not None:
                        from app.services.restricted_incidents import member_incidents
                        if not await member_incidents(restricted, user, select(Incident).where(Incident.id == incident_id)):
                            continue
                    else:
                        async with incident_session() as s:
                            incident = await s.get(Incident, incident_id)
                            if incident is None or not can_access(incident, user) or not await is_member(s, incident.id, user.oid):
                                continue
                    safe_event = json.dumps({"kind": "incident.updated", "data": {"id": incident_id}})
                    yield f"data: {safe_event}\n\n"
                except (ValueError, TypeError, AttributeError):
                    continue
        finally:
            if pending is not None:
                pending.cancel()
                await asyncio.gather(pending, return_exceptions=True)
            await stream.aclose()

    return StreamingResponse(events(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


# ----------------------------------------------------------------------------- playbooks
@router.get("/playbooks", response_model=list[PlaybookOut], tags=["playbooks"])
async def list_playbooks(status: str | None = None, user: User = Depends(require_analyst())) -> list[PlaybookOut]:
    restricted = get_stores().restricted_reads
    if restricted is not None:
        rows = await restricted_member_playbooks(restricted, user.oid, status)
    else:
        async with incident_session() as s:
            rows = await member_playbooks(s, user.oid, status)
    return [PlaybookOut(**{k: getattr(p, k) for k in PlaybookOut.model_fields}) for p in rows]


@router.post("/playbooks/{playbook_id}/approve", status_code=204, tags=["playbooks"])
async def approve_playbook(playbook_id: str, user: User = Depends(require_sme())) -> None:
    await actions.approve_playbook(playbook_id, user)


# ----------------------------------------------------------------------------- pipeline ingest (service role)
class _PushSource(IncidentSource):
    name = "rapid7"

    async def fetch_new(self):  # pragma: no cover - push source has nothing to poll
        return []

    def link_for(self, record):
        return record.get("source_url") or record.get("link")


@router.post("/pipeline/ingest", response_model=IngestOut, tags=["pipeline"])
async def ingest(body: IngestIn, user: User = Depends(require_pipeline())) -> IngestOut:
    created, rejected, dups, errors = [], 0, 0, []
    src = _PushSource()
    for rec in body.records:
        out = await process_record(rec, src)
        if out.status == "created":
            created.append(out.incident_id)
        elif out.status == "rejected":
            rejected += 1
        elif out.status == "duplicate":
            dups += 1
        else:
            errors.append("Incident ingestion failed")
    return IngestOut(created=created, rejected=rejected, duplicates=dups, errors=errors)
