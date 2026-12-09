"""Three separate stores, each with its own engine and declarative base.

raw       - restricted: raw incidents + PII vault (never read by the LLM path)
incidents - masked incidents, analyses, SIRs, playbooks, ticket history, verdict events
overview  - rolling 24-hour SOC snapshots
SQLite today; the same models run on Supabase/PostgreSQL by changing the URLs.
"""
from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from sqlalchemy import event
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase

from app.core.config import get_settings


class RawBase(DeclarativeBase):
    pass


class IncidentBase(DeclarativeBase):
    pass


class OverviewBase(DeclarativeBase):
    pass


def _make_engine(url: str) -> AsyncEngine:
    if url.startswith("sqlite"):
        path = url.split("///", 1)[-1]
        if path and path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        engine = create_async_engine(url, connect_args={"timeout": 30})

        @event.listens_for(engine.sync_engine, "connect")
        def _sqlite_pragmas(dbapi_conn, _):  # pragma: no cover - driver hook
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL")
            cur.execute("PRAGMA foreign_keys=ON")
            cur.close()

        return engine
    return create_async_engine(url, pool_pre_ping=True, pool_size=2, max_overflow=0, pool_timeout=30, pool_recycle=300)


class Stores:
    def __init__(self) -> None:
        s = get_settings()
        urls = (
            s.raw_db_url,
            s.incident_db_url,
            s.overview_db_url,
        )

        if (
            s.storage_backend == "supabase"
            and len(set(urls)) == 1
        ):
            shared = create_async_engine(
                s.incident_db_url,
                pool_pre_ping=True,
                pool_size=4,
                max_overflow=0,
                pool_timeout=30,
                pool_recycle=300,
            )

            self.raw_engine = shared
            self.incident_engine = shared
            self.overview_engine = shared

        else:
            self.raw_engine = _make_engine(s.raw_db_url)
            self.incident_engine = _make_engine(s.incident_db_url)
            self.overview_engine = _make_engine(s.overview_db_url)
        self.raw = async_sessionmaker(self.raw_engine, expire_on_commit=False)
        self.incidents = async_sessionmaker(self.incident_engine, expire_on_commit=False)
        self.overview = async_sessionmaker(self.overview_engine, expire_on_commit=False)
        self.restricted_read_engine = None
        self.restricted_reads = None
        if s.restricted_read_db_url:
            if s.storage_backend != "supabase" or not s.restricted_read_db_url.startswith("postgresql+asyncpg://"):
                raise ValueError("Restricted read connection requires Supabase PostgreSQL/asyncpg")
            self.restricted_read_engine = _make_engine(s.restricted_read_db_url)
            self.restricted_reads = async_sessionmaker(self.restricted_read_engine, expire_on_commit=False)

    async def create_all(self) -> None:
        """Development convenience; production uses Alembic migrations."""
        from app.db import models  # noqa: F401  (register tables)

        for engine, base in ((self.raw_engine, RawBase), (self.incident_engine, IncidentBase), (self.overview_engine, OverviewBase)):
            async with engine.begin() as conn:
                await conn.run_sync(base.metadata.create_all)

    async def dispose(self) -> None:
        engines = {
            self.raw_engine,
            self.incident_engine,
            self.overview_engine,
        }

        if self.restricted_read_engine is not None:
            engines.add(self.restricted_read_engine)
        for e in engines:
            await e.dispose()


_stores: Stores | None = None


def get_stores() -> Stores:
    global _stores
    if _stores is None:
        _stores = Stores()
    return _stores


def reset_stores() -> None:
    """Tests: rebuild engines after settings change."""
    global _stores
    _stores = None


@asynccontextmanager
async def incident_session() -> AsyncIterator[AsyncSession]:
    async with get_stores().incidents() as s:
        yield s


@asynccontextmanager
async def raw_session() -> AsyncIterator[AsyncSession]:
    async with get_stores().raw() as s:
        yield s


@asynccontextmanager
async def overview_session() -> AsyncIterator[AsyncSession]:
    async with get_stores().overview() as s:
        yield s
