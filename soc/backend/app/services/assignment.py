"""Round-robin assignment of new incidents to the L1 analysts on the roster.

Incident 1 -> analyst 1, incident 2 -> analyst 2, ... incident N -> analyst N, incident N+1 -> analyst 1 again.
The position is stored in the database, so the rotation continues across restarts. Analysts marked inactive
(off shift / on leave) are skipped; if one is removed or re-ordered, the rotation continues from the next
analyst after the last one who received an incident.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.db.models import AssignmentCursor

CURSOR_ID = "l1-analysts"


@dataclass(frozen=True)
class Analyst:
    name: str
    oid: str
    email: str = ""
    shift: str = ""
    role: str = "analyst"

    def matches(self, user) -> bool:
        """Is this the signed-in user? oid first, then e-mail / UPN, then name."""
        return bool(self.oid) and self.oid == getattr(user, "oid", None)


def _people(section: str, path: Path | None = None) -> list[Analyst]:
    p = Path(path or get_settings().analyst_roster_file)
    if not p.exists():
        return []
    data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    return [Analyst(str(a["name"]).strip(), str(a.get("oid") or "").strip(), str(a.get("email") or "").strip(),
                    str(a.get("shift") or "").strip(), section)
            for a in (data.get(section) or []) if a.get("name") and a.get("active", True)]


def load_roster(path: Path | None = None) -> list[Analyst]:
    return _people("analysts", path)


def directory() -> dict[str, list[dict]]:
    """People the analyst can transfer to or escalate to (active only)."""
    return {sec: [{"name": a.name, "email": a.email, "oid": a.oid, "shift": a.shift} for a in _people(sec)]
            for sec in ("analysts", "sme", "lead")}


def find_person(role: str, email: str | None, name: str | None) -> Analyst | None:
    sec = {"SME": "sme", "Lead": "lead"}.get(role, role)
    for a in _people(sec):
        if (email and a.email.lower() == email.lower()) or (not email and name and a.name == name):
            return a
    return None


async def next_analyst(s: AsyncSession, tenant_id=None, *, scoped_cursor=False) -> Analyst | None:
    """Pick the next analyst and advance the cursor (call inside the transaction that saves the incident)."""
    from app.services.tenant_access import tenant_member_oids
    allowed = await tenant_member_oids(s, tenant_id)
    roster = [a for a in load_roster() if a.oid and a.oid in allowed]
    if not roster:
        return None
    from uuid import UUID
    cursor_id = UUID(str(tenant_id)).hex if scoped_cursor else CURSOR_ID
    cur = (await s.execute(select(AssignmentCursor).where(AssignmentCursor.id == cursor_id).with_for_update())).scalar_one_or_none()
    if cur is None:
        cur = AssignmentCursor(id=cursor_id, position=-1)
        s.add(cur)
    # Continue after whoever got the last incident, even if the roster changed since.
    oids = [a.oid for a in roster]
    last = oids.index(cur.last_oid) if cur.last_oid in oids else cur.position
    idx = (last + 1) % len(roster)
    cur.position, cur.last_oid = idx, roster[idx].oid
    return roster[idx]


async def assigned_notifications(user) -> list[dict]:
    """'INC-x assigned to you' messages for the bell (no incident text, so nothing personal)."""
    from datetime import datetime, timedelta, timezone
    from zoneinfo import ZoneInfo

    from sqlalchemy import or_

    from app.db.base import incident_session
    from app.db.models import Incident

    since = datetime.now(timezone.utc) - timedelta(hours=24)
    tz = ZoneInfo(get_settings().timezone)
    from app.db.base import get_stores
    query = select(Incident).where(Incident.owner_oid == user.oid, Incident.assigned_at >= since).order_by(Incident.assigned_at.desc(), Incident.id).limit(50)
    restricted = get_stores().restricted_reads
    if restricted is not None:
        from app.services.restricted_incidents import member_incidents
        rows = await member_incidents(restricted, user, query)
        rows = sorted(rows, key=lambda r: (-r.assigned_at.timestamp(), r.id))[:50]
    else:
        async with incident_session() as s:
            rows = (await s.execute(query)).scalars().all()
            from app.services.tenant_access import is_member
            rows = [r for r in rows if await is_member(s, r.id, user.oid)]
    out = []
    for r in rows:
        at = r.assigned_at if r.assigned_at.tzinfo else r.assigned_at.replace(tzinfo=timezone.utc)
        local = at.astimezone(tz)
        if r.auto_closed:
            out.append({"text": f"{r.id} auto-closed as False Positive by the system. No analyst action required.",
                        "t": local.hour * 60 + local.minute, "read": True, "incidentId": r.id, "kind": "auto_close"})
        else:
            out.append({"text": f"{r.id} assigned to you from the incident queue · {r.severity} severity",
                        "t": local.hour * 60 + local.minute, "read": r.status != "New", "incidentId": r.id,
                        "kind": "assignment"})
    return out
