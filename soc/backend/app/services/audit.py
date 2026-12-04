from __future__ import annotations

from app.db.base import incident_session
from app.db.models import AuditLog


async def record(category: str, action: str, target: str, actor_oid: str | None = None, actor_name: str = "System",
                 outcome: str = "Completed") -> None:
    async with incident_session() as s:
        s.add(AuditLog(category=category, action=action, target=target, actor_oid=actor_oid, actor_name=actor_name,
                       outcome=outcome))
        await s.commit()
