"""Explicit transaction scope for future restricted PostgreSQL paths.

Callers must resolve tenant identity using trusted membership or ingestion
provenance before entering this scope. A UUID alone is not authorization.
Never pass a tenant identifier directly from an HTTP request or queue payload.
"""
from contextlib import asynccontextmanager
from uuid import UUID

from sqlalchemy import text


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
            await session.execute(text("SELECT set_config('microlenz.tenant_id', :tenant, true)"),
                                  {"tenant": str(tenant)})
            yield session
