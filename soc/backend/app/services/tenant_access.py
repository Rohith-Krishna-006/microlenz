"""Fail-closed membership checks for the existing PostgreSQL tenant schema."""
from fastapi import HTTPException
from sqlalchemy import text


async def is_member(s, incident_id: str, oid: str) -> bool:
    if not oid or not incident_id:
        return False
    result = await s.execute(text("""
        SELECT EXISTS (
            SELECT 1 FROM public.incidents i
            JOIN public.soc_tenants t ON t.id = i.tenant_id AND t.active
            JOIN public.soc_tenant_memberships m ON m.tenant_id = t.id AND m.active
            WHERE i.id = :incident_id AND m.user_oid = :oid
        )
    """), {"incident_id": incident_id, "oid": oid})
    return bool(result.scalar_one())


async def require_member(s, incident_id: str, oid: str) -> None:
    if not await is_member(s, incident_id, oid):
        raise HTTPException(404, "Incident not found")


async def shared_membership(s, actor_oid: str, target_oid: str) -> bool:
    if not actor_oid or not target_oid:
        return False
    result = await s.execute(text("""
        SELECT EXISTS (
            SELECT 1 FROM public.soc_tenant_memberships a
            JOIN public.soc_tenant_memberships b ON b.tenant_id = a.tenant_id
            JOIN public.soc_tenants t ON t.id = a.tenant_id AND t.active
            WHERE a.user_oid = :actor AND b.user_oid = :target AND a.active AND b.active
        )
    """), {"actor": actor_oid, "target": target_oid})
    return bool(result.scalar_one())


async def resolve_pull_tenant(s, source, record):
    """Only the server-side Rapid7 poller is trusted for the current lab binding."""
    from app.pipeline.sources.rapid7 import Rapid7Source
    if type(source) is not Rapid7Source:
        return None
    org = str(record.get("tenant_id") or "").strip().lower()
    if not org or org not in source.allowed_tenants:
        return None
    return (await s.execute(text("""
        SELECT id FROM public.soc_tenants
        WHERE name = 'MicrolenZ Lab' AND active
    """))).scalar_one_or_none()


async def active_tenant_for_incident(s, incident_id):
    return (await s.execute(text("""
        SELECT t.id FROM public.incidents i
        JOIN public.soc_tenants t ON t.id = i.tenant_id AND t.active
        WHERE i.id = :id
    """), {"id": incident_id})).scalar_one_or_none()


async def tenant_member_oids(s, tenant_id):
    if tenant_id is None:
        return set()
    result = await s.execute(text("""
        SELECT m.user_oid FROM public.soc_tenant_memberships m
        JOIN public.soc_tenants t ON t.id = m.tenant_id AND t.active
        WHERE m.tenant_id = :tenant AND m.active
    """), {"tenant": tenant_id})
    return set(result.scalars().all())
