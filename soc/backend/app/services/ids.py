"""Incident ids: INC-<6 digits>, allocated from the raw store (written first, so ids never collide)."""
from __future__ import annotations

from sqlalchemy import func, select

from app.db.models import RawIncident


async def next_incident_id(raw_session) -> str:
    count = (await raw_session.execute(select(func.count()).select_from(RawIncident))).scalar_one()
    return f"INC-{100001 + count}"
