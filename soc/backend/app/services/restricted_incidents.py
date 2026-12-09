"""Read incident data only inside a verified membership transaction."""
from app.db.tenant_context import member_tenant_ids, member_transaction
from app.db.models import Incident
from app.services.access import can_access


async def member_incidents(factory, user, query, *, project=None):
    """Apply the ownership policy before returning data or invoking a projector.

    The query must select Incident. Projectors run in the same transaction,
    including any access to incident-associated records. No privileged fallback.
    """
    rows = []
    for tenant in await member_tenant_ids(factory, user.oid):
        async with member_transaction(factory, tenant, user.oid) as session:
            result = await session.execute(query.where(Incident.tenant_id == tenant))
            for incident in result.scalars().all():
                if incident.tenant_id != tenant or not can_access(incident, user):
                    continue
                rows.append(await project(session, incident) if project else incident)
    return rows
