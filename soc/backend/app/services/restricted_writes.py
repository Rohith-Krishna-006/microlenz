"""Opt-in scoped mutations; the existing connection remains the default."""
from contextlib import asynccontextmanager

from fastapi import HTTPException
from sqlalchemy import insert, select

from app.core.config import get_settings
from app.db.base import get_stores, incident_session
from app.db.models import AuditLog, Incident, Playbook
from app.db.tenant_context import member_tenant_ids, member_transaction, incident_transaction
from app.services.tenant_access import active_tenant_for_incident


def write_factory():
    if not get_settings().restricted_workflow_writes:
        return None
    factory = get_stores().restricted_reads
    if factory is None:
        raise RuntimeError('Restricted writes require a restricted database connection')
    return factory


@asynccontextmanager
async def workflow_write(user, model, target, category, action):
    """Scope a mutation to a verified membership; audit atomically with it."""
    factory = write_factory()
    async def audit(session):
        # Inline insert avoids requiring SELECT access to historical audit rows.
        await session.execute(insert(AuditLog).inline().values(
            category=category, action=action, target=target,
            actor_oid=user.oid, actor_name=user.name, outcome='Completed'))
    if factory is None:
        async with incident_session() as session:
            yield session
            await audit(session)
            await session.commit()
        return
    for tenant in await member_tenant_ids(factory, user.oid):
        async with member_transaction(factory, tenant, user.oid) as session:
            found = (await session.execute(select(model.id).where(
                model.id == target, model.tenant_id == tenant))).scalar_one_or_none()
            if found is None:
                continue
            yield session
            await audit(session)
            return
    raise HTTPException(404, 'Record not found')


@asynccontextmanager
async def worker_write(incident_id):
    """Trusted server-side lookup only; restricted transaction rechecks it."""
    factory = write_factory()
    if factory is None:
        async with incident_session() as session:
            yield session
            await session.commit()
        return
    async with incident_session() as lookup:
        tenant = await active_tenant_for_incident(lookup, incident_id)
    if tenant is None:
        raise PermissionError('Active incident tenant required')
    async with incident_transaction(factory, tenant, incident_id) as session:
        yield session
