"""Test settings: isolated SQLite stores in a temp dir, mock LLM, in-process live bus, no background workers."""
import json
import os
import tempfile
from pathlib import Path

_TMP = Path(tempfile.mkdtemp(prefix="microlenz-test-"))
os.environ.update({
    "RAW_DB_URL": f"sqlite+aiosqlite:///{_TMP / 'raw.db'}",
    "INCIDENT_DB_URL": f"sqlite+aiosqlite:///{_TMP / 'incidents.db'}",
    "OVERVIEW_DB_URL": f"sqlite+aiosqlite:///{_TMP / 'overview.db'}",
    "LLM_PROVIDER": "mock", "REDIS_URL": "", "AUTH_MODE": "dev", "RUN_PIPELINE_WORKER": "false",
    "PSEUDONYM_KEY": "test-pseudonym-key",
})

import pytest  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="session")
def samples() -> list[dict]:
    return json.loads((ROOT / "samples" / "rapid7_sample_incidents.json").read_text(encoding="utf-8"))


@pytest.fixture(scope="session")
def registry():
    from app.privacy.registry import get_registry
    return get_registry()


@pytest.fixture(scope="session")
async def stores():
    from app.db.base import get_stores
    from app.pipeline.orchestrator import seed_knowledge_if_empty
    st = get_stores()
    await st.create_all()
    await seed_knowledge_if_empty()
    yield st
    await st.dispose()
