"""MicrolenZ SOC API (FastAPI)."""
from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.v1.routes import router
from app.core.config import get_settings
from app.db.base import get_stores
from app.pipeline import classifier, retrieval
from app.pipeline.orchestrator import run_poller, seed_knowledge_if_empty, run_analysis_worker, _require_shared_db
from app.pipeline.sources.rapid7 import build_source
from app.services import overview
from app.services.live import get_bus

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("microlenz")


@asynccontextmanager
async def lifespan(app: FastAPI):
    s = get_settings()
    stores = get_stores()
    if s.storage_backend == "sqlite":
        await stores.create_all()  # Supabase/PostgreSQL: run `alembic upgrade head` instead
    if s.restricted_ingestion and not s.restricted_workflow_writes:
        raise RuntimeError("Restricted ingestion requires restricted worker writes")
    if s.restricted_workflow_writes or s.restricted_ingestion:
        if stores.restricted_reads is None or s.analysis_queue_mode != "redis":
            raise RuntimeError("Restricted writes require the restricted DB connection and Redis coordinator")
    if not (s.restricted_workflow_writes or s.restricted_ingestion):
        await seed_knowledge_if_empty()
    _require_shared_db()
    if s.analysis_queue_mode == "redis":
        from app.pipeline.redis_worker import queue_url, run_redis_worker
        queue_url()  # fail startup rather than silently losing the worker on bad credentials
        worker = run_redis_worker()
    else:
        worker = run_analysis_worker()
    tasks: list[asyncio.Task] = [asyncio.create_task(worker, name="analysis-worker")]
    if s.run_pipeline_worker:
        tasks.append(asyncio.create_task(run_poller(build_source()), name="source-poller"))
        # Global overview generation disabled until tenant provenance is established.
    log.info("MicrolenZ API ready (storage=%s, source=%s, llm=%s)", s.storage_backend, s.source, s.llm_provider)
    yield
    for t in tasks:
        t.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)
    await get_bus().close()
    await stores.dispose()


def create_app() -> FastAPI:
    s = get_settings()
    app = FastAPI(title=s.app_name, version="1.0.0", lifespan=lifespan,
                  openapi_url=f"{s.api_prefix}/openapi.json", docs_url=f"{s.api_prefix}/docs")
    app.add_middleware(CORSMiddleware, allow_origins=s.cors_origins, allow_credentials=True,
                       allow_methods=["GET", "POST"], allow_headers=["Authorization", "Content-Type"])
    app.include_router(router, prefix=s.api_prefix)
    return app


app = create_app()
