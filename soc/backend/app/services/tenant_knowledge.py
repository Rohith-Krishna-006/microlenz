"""Reusable knowledge is scoped to active tenants and explicitly versioned provenance.
Legacy rows, including mapped legacy playbooks, are never promoted by this module.
"""
from sqlalchemy import select, text
from app.db.models import Analysis, HistoricalCase, Playbook
from app.services.tenant_access import active_tenant_for_incident

ORIGIN = 'tenant_v1'


def scoped(model, tenant_id):
    if tenant_id is None:
        raise ValueError('Tenant required')
    table = model.__tablename__
    return select(model).where(model.origin == ORIGIN, text(
        f'{table}.tenant_id = :knowledge_tenant AND EXISTS '
        f'(SELECT 1 FROM public.soc_tenants t WHERE t.id = {table}.tenant_id AND t.active)'
    ).bindparams(knowledge_tenant=tenant_id))


async def load_knowledge(s, tenant_id):
    if tenant_id is None:
        return [], []
    pbs = (await s.execute(scoped(Playbook, tenant_id).where(Playbook.status == 'approved'))).scalars()
    cases = (await s.execute(scoped(HistoricalCase, tenant_id))).scalars()
    return ([{k: getattr(p, k) for k in ('id', 'name', 'applies_to', 'steps', 'reasoning', 'status')} for p in pbs],
            [{k: getattr(c, k) for k in ('id', 'title', 'summary', 'steps_followed', 'outcome', 'playbook_id')} for c in cases])


async def visible_analysis(s, incident_id, tenant_id):
    if tenant_id is None:
        return None
    rows = (await s.execute(select(Analysis).where(Analysis.incident_id == incident_id)
                            .order_by(Analysis.id.desc()).limit(1))).scalars().all()
    if rows and (rows[0].guard or {}).get('tenant_scope_v1') == str(tenant_id):
        return rows[0]
    return None


async def member_playbooks(s, oid, status=None):
    if not oid:
        return []
    q = select(Playbook).where(Playbook.origin == ORIGIN, text('EXISTS (SELECT 1 FROM public.soc_tenant_memberships m '
        'JOIN public.soc_tenants t ON t.id = m.tenant_id AND t.active '
        'WHERE m.tenant_id = playbooks.tenant_id AND m.active AND m.user_oid = :oid)').bindparams(oid=oid))
    if status is not None:
        q = q.where(Playbook.status == status)
    return list((await s.execute(q.order_by(Playbook.id))).scalars())


async def restricted_member_playbooks(session_factory, oid, status=None):
    from app.db.tenant_context import member_tenant_ids, member_transaction
    rows = []
    for tenant in await member_tenant_ids(session_factory, oid):
        async with member_transaction(session_factory, tenant, oid) as session:
            rows.extend(await member_playbooks(session, oid, status))
    return sorted(rows, key=lambda p: p.id)


async def restricted_incident_knowledge(session_factory, incident_id, tenant_id):
    from app.db.tenant_context import incident_transaction
    async with incident_transaction(session_factory, tenant_id, incident_id) as session:
        return await load_knowledge(session, tenant_id)
