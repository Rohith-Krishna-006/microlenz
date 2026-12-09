"""Explicit transaction scope for future restricted PostgreSQL paths.

Callers must resolve tenant identity using trusted membership or ingestion
provenance before entering this scope. A UUID alone is not authorization.
Never pass a tenant identifier directly from an HTTP request or queue payload.
"""
from contextlib import asynccontextmanager
from uuid import UUID

from sqlalchemy import text


async def _assert_restricted(session):
    if session.get_bind().dialect.name != "postgresql":
        raise RuntimeError("Tenant transactions require PostgreSQL")
    role = (await session.execute(text("""
        SELECT current_user = 'microlenz_backend'
            AND session_user = current_user
            AND NOT rolsuper AND NOT rolbypassrls
        FROM pg_catalog.pg_roles WHERE rolname = current_user
    """))).scalar_one()
    if not role:
        raise RuntimeError("Restricted database login required")


def _actor(oid):
    if not isinstance(oid, str) or not oid.strip():
        raise ValueError("Authenticated actor required")
    return oid


@asynccontextmanager
async def tenant_transaction(session_factory, verified_tenant_id):
    """Own a fresh session and one transaction; require a restricted login.

    Existing callers must not commit or roll back inside the yielded block.
    This helper does not elevate privileges or impersonate a database role.
    """
    tenant = UUID(str(verified_tenant_id))
    if tenant.int == 0:
        raise ValueError("A verified nonzero tenant is required")
    async with session_factory() as session:
        async with session.begin():
            await _assert_restricted(session)
            await session.execute(text("SELECT set_config('microlenz.tenant_id', :tenant, true)"),
                                  {"tenant": str(tenant)})
            await session.execute(text("SELECT set_config('microlenz.actor_oid', '', true)"))
            yield session


async def member_tenant_ids(session_factory, authenticated_oid):
    """Discover only active memberships of a server-authenticated actor."""
    oid = _actor(authenticated_oid)
    async with session_factory() as session:
        async with session.begin():
            await _assert_restricted(session)
            await session.execute(text("SELECT set_config('microlenz.tenant_id', '', true)"))
            await session.execute(text("SELECT set_config('microlenz.actor_oid', :oid, true)"), {"oid": oid})
            result = await session.execute(text("""
                SELECT DISTINCT m.tenant_id
                FROM public.soc_tenant_memberships m
                JOIN public.soc_tenants t ON t.id = m.tenant_id AND t.active
                WHERE m.user_oid::text = :oid AND m.active
                ORDER BY m.tenant_id
            """), {"oid": oid})
            return list(result.scalars().all())


@asynccontextmanager
async def member_transaction(session_factory, tenant_id, authenticated_oid):
    """Recheck active membership inside the scoped data transaction."""
    oid = _actor(authenticated_oid)
    async with tenant_transaction(session_factory, tenant_id) as session:
        # Keep actor discovery disabled during tenant-scoped access.
        member = (await session.execute(text("""
            SELECT EXISTS (
                SELECT 1 FROM public.soc_tenant_memberships m
                JOIN public.soc_tenants t ON t.id = m.tenant_id AND t.active
                WHERE m.tenant_id = :tenant AND m.user_oid::text = :oid AND m.active
            )
        """), {"tenant": UUID(str(tenant_id)), "oid": oid})).scalar_one()
        if not member:
            raise PermissionError("Active tenant membership required")
        yield session


@asynccontextmanager
async def incident_transaction(session_factory, verified_tenant_id, incident_id):
    """Worker scope: tenant must come from trusted server-side incident lookup."""
    async with tenant_transaction(session_factory, verified_tenant_id) as session:
        allowed = (await session.execute(text("""
            SELECT EXISTS (
                SELECT 1 FROM public.incidents i
                JOIN public.soc_tenants t ON t.id = i.tenant_id AND t.active
                WHERE i.id = :id AND i.tenant_id = :tenant
            )
        """), {"id": incident_id, "tenant": UUID(str(verified_tenant_id))})).scalar_one()
        if not allowed:
            raise PermissionError("Active incident tenant required")
        yield session
