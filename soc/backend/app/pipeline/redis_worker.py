"""Single-EC2 Redis analysis coordinator. PostgreSQL remains the durable queue."""
from __future__ import annotations

import asyncio
import logging
import stat
from contextlib import asynccontextmanager

from sqlalchemy import func, select, update, text

from app.core.config import get_settings
from app.db.base import incident_session
from app.db.models import Incident, TicketEvent
from app.services.restricted_writes import write_factory
from app.db.tenant_context import incident_transaction
from app.services.tenant_access import active_tenant_for_incident
from app.pipeline.orchestrator import _require_shared_db, execute_claimed_incident, _notify
from app.services.stream_queue import StreamQueue, DLQ
from app.services.stream_dispatch import CONSUMER, dispatch_once

log = logging.getLogger(__name__)


def _eligible():
    return text("EXISTS (SELECT 1 FROM public.soc_tenants t WHERE t.id = incidents.tenant_id AND t.active)")


@asynccontextmanager
async def _queue_scope(incident_id):
    factory = write_factory()
    if factory is None:
        async with incident_session() as s:
            yield s
            await s.commit()
        return
    # Queue payload provides only an ID, never a trusted tenant. This metadata
    # lookup remains privileged until a separate dispatcher role is installed.
    async with incident_session() as lookup:
        tenant = await active_tenant_for_incident(lookup, incident_id)
    if tenant is None:
        yield None
        return
    async with incident_transaction(factory, tenant, incident_id) as s:
        yield s


async def recover_interrupted():
    # Only safe with a single active coordinator, no other analysis worker.
    if write_factory() is None:
        async with incident_session() as s:
            await s.execute(update(Incident).where(Incident.pipeline_status == "analysing",
                                                  Incident.masking_status == "ok")
                            .values(pipeline_status="pending"))
            await s.commit()
        return
    # Discover metadata globally; mutate each incident in a verified RLS scope.
    async with incident_session() as lookup:
        ids = list((await lookup.scalars(select(Incident.id).where(
            Incident.pipeline_status == "analysing", Incident.masking_status == "ok", _eligible()
        ))).all())
    for incident_id in ids:
        async with _queue_scope(incident_id) as s:
            if s is not None:
                await s.execute(update(Incident).where(Incident.id == incident_id,
                    Incident.pipeline_status == "analysing", Incident.masking_status == "ok"
                ).values(pipeline_status="pending"))


async def pending_ids(limit):
    query = select(Incident.id).where(Incident.pipeline_status == "pending", Incident.masking_status == "ok")
    if write_factory() is not None:
        query = query.where(_eligible())
    async with incident_session() as s:
        return list((await s.scalars(query.order_by(Incident.received_at, Incident.id).limit(limit))).all())


async def _status(incident_id):
    async with _queue_scope(incident_id) as s:
        if s is None:
            return "ineligible"
        inc = await s.get(Incident, incident_id)
        if not inc:
            return "missing"
        if inc.masking_status != "ok":
            return "ineligible"
        return inc.pipeline_status


async def _record_failure(incident_id):
    async with _queue_scope(incident_id) as s:
        if s is None:
            return
        inc = await s.get(Incident, incident_id, with_for_update=True)
        if not inc or inc.pipeline_status != "analysing":
            return
        attempts = (await s.execute(select(func.count()).select_from(TicketEvent).where(
            TicketEvent.incident_id == incident_id,
            TicketEvent.text == "AI analysis attempt failed"))).scalar_one()
        s.add(TicketEvent(incident_id=incident_id, text="AI analysis attempt failed"))
        inc.pipeline_status = "pending" if attempts < 2 else "failed"
        if inc.pipeline_status == "failed":
            s.add(TicketEvent(incident_id=incident_id, text="AI queue retry limit reached; manual review required"))


async def run_job(incident_id):
    async with _queue_scope(incident_id) as s:
        if s is None:
            return "ineligible"
        inc = await s.get(Incident, incident_id, with_for_update=True)
        if not inc:
            return "missing"
        if inc.masking_status != "ok":
            return "ineligible"
        if inc.pipeline_status != "pending":
            return inc.pipeline_status
        inc.pipeline_status = "analysing"
    try:
        await execute_claimed_incident(incident_id)
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        log.warning("Analysis job %s failed (%s)", incident_id, type(exc).__name__)
        await _record_failure(incident_id)
        await _notify("incident.updated", {"id": incident_id})
        await asyncio.sleep(2)
    return await _status(incident_id)


def queue_url():
    path = get_settings().analysis_queue_url_file
    if not path.is_file() or stat.S_IMODE(path.stat().st_mode) & 0o077:
        raise RuntimeError("Redis credential file missing or not private")
    url = path.read_text().strip()
    if not url:
        raise RuntimeError("Redis credential file empty")
    return url


async def run_redis_worker():
    _require_shared_db()
    settings = get_settings()
    # On this EC2 a single systemd API process is required. The local file lock
    # guards against a second patched Redis coordinator on the same checkout.
    import fcntl
    lock_path = settings.analysis_queue_url_file.parent / "data" / ".analysis-worker.lock"
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        q = StreamQueue(queue_url())
        try:
            needs_recovery = True
            while True:
                try:
                    if needs_recovery:
                        await q.initialize()
                        consumers = await q.redis.xinfo_consumers(q.stream, q.group)
                        if any(c["name"] != CONSUMER and c["pending"] for c in consumers):
                            raise RuntimeError("Unexpected consumer has pending work")
                        await recover_interrupted()
                        needs_recovery = False
                        log.info("Redis analysis worker ready (workers=%d)", settings.analysis_queue_workers)
                    if not await dispatch_once(q, pending_ids, run_job, settings.analysis_queue_workers, DLQ):
                        await asyncio.sleep(1)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    log.warning("Redis analysis coordinator retrying (%s)", type(exc).__name__)
                    needs_recovery = True
                    await asyncio.sleep(5)
        finally:
            await q.close()
