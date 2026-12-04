"""Alembic for the three stores. Usage: alembic -n raw|incidents|overview upgrade head"""
import asyncio

from alembic import context
from sqlalchemy.ext.asyncio import create_async_engine

from app.core.config import get_settings
from app.db import models  # noqa: F401  (register tables)
from app.db.base import IncidentBase, OverviewBase, RawBase

store = context.config.config_ini_section
s = get_settings()
url, meta = {"raw": (s.raw_db_url, RawBase.metadata), "incidents": (s.incident_db_url, IncidentBase.metadata),
             "overview": (s.overview_db_url, OverviewBase.metadata)}[store]


def _run(conn):
    context.configure(connection=conn, target_metadata=meta, version_table=f"alembic_version_{store}",
                      render_as_batch=url.startswith("sqlite"))
    with context.begin_transaction():
        context.run_migrations()


async def main():
    engine = create_async_engine(url)
    async with engine.connect() as conn:
        await conn.run_sync(_run)
        await conn.commit()
    await engine.dispose()


if context.is_offline_mode():
    context.configure(url=url, target_metadata=meta, literal_binds=True)
    with context.begin_transaction():
        context.run_migrations()
else:
    asyncio.run(main())
