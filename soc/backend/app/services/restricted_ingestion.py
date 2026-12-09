"""Opt-in ingestion scope. The legacy store is retained only for trusted routing,
legacy duplicate detection and global numeric ID allocation in this path.
All payload and cursor writes use the restricted transaction.
"""
from contextlib import asynccontextmanager
from sqlalchemy import select, text
from app.core.config import get_settings
from app.db.base import get_stores, incident_session
from app.db.models import Incident, RawIncident
from app.db.tenant_context import tenant_transaction
from app.services.tenant_access import resolve_pull_tenant
from app.services.ids import next_incident_id


async def duplicate_or_raw(session, source_name, ref):
    existing = (await session.execute(select(Incident.id).where(
        Incident.source == source_name, Incident.source_ref == ref))).scalar_one_or_none()
    if existing:
        return ('duplicate', existing)
    raw_id = (await session.execute(select(RawIncident.id).where(
        RawIncident.source == source_name, RawIncident.source_ref == ref))).scalar_one_or_none()
    return ('error', raw_id) if raw_id else None


@asynccontextmanager
async def ingestion_write(source, record, ref):
    """Yield (session, tenant, numeric ID, duplicate) and own the commit.

    All enabled ingestors must use this path; the advisory lock does not
    coordinate with old deployments or external writers. Never run both.
    """
    if not get_settings().restricted_ingestion:
        async with incident_session() as session:
            tenant = await resolve_pull_tenant(session, source, record)
            incident_id = await next_incident_id(session)
            yield session, tenant, incident_id, None
            await session.commit()
        return
    factory = get_stores().restricted_reads
    if factory is None:
        raise RuntimeError('Restricted ingestion requires a restricted connection')
    async with incident_session() as routing:
        async with routing.begin():
            tenant = await resolve_pull_tenant(routing, source, record)
            if tenant is None:
                raise PermissionError('Verified Rapid7 tenant required for restricted ingestion')
            # Serialize global ID allocation across migrated ingestors. No payload is read.
            await routing.execute(text('SELECT pg_advisory_xact_lock(1836219184, 4)'))
            duplicate = await duplicate_or_raw(routing, source.name, ref)
            if duplicate:
                yield None, tenant, None, duplicate
                return
            number = (await routing.execute(text("""
                SELECT GREATEST(100000, COALESCE(MAX(substring(id FROM 5)::numeric), 0)) + 1
                FROM (SELECT id FROM public.incidents UNION ALL
                      SELECT id FROM public.raw_incidents) ids
                WHERE id ~ '^INC-[0-9]+$'
            """))).scalar_one()
            async with tenant_transaction(factory, tenant) as session:
                active = (await session.execute(text('SELECT EXISTS (SELECT 1 FROM public.soc_tenants WHERE id = :tenant AND active)'), {'tenant': tenant})).scalar_one()
                if not active:
                    raise PermissionError('Active ingestion tenant required')
                yield session, tenant, f'INC-{int(number)}', None
