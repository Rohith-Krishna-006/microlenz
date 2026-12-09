"""Synthetic fixtures; DB integration tests require a dedicated local Unix-socket PostgreSQL cluster."""
import json
import os
import tempfile
from pathlib import Path
from urllib.parse import quote
from uuid import UUID

import yaml
from cryptography.fernet import Fernet

_TMP_OWNER = tempfile.TemporaryDirectory(prefix="microlenz-test-")
_TMP = Path(_TMP_OWNER.name)
TEST_TENANT = UUID("11111111-2222-4333-8444-555555555555")
OTHER_TENANT = UUID("11111111-2222-4333-8444-555555555556")
TEST_ORG = "11111111-2222-4333-8444-555555555557"
TEST_ROSTER = ["Anika", "Rahul", "Meera"]

(_TMP / "clients.yml").write_text(yaml.safe_dump({"clients": [
    {"name": "MicrolenZ Lab", "tenant_ids": [TEST_ORG]},
    {"name": "Helios Bank", "aliases": ["Helios"], "domains": ["helios-bank.com"]},
    {"name": "Ameri", "domains": ["ameri.in"]},
    {"name": "Vertex Logistics", "domains": ["vertex-logistics.example"]},
]}), encoding="utf-8")


def _person(name, email):
    return {"name": name, "oid": f"oid-{name}", "email": email, "active": True}


(_TMP / "analysts.yml").write_text(yaml.safe_dump({
    "analysts": [_person(n, f"{n.lower()}@microlenz.example") for n in TEST_ROSTER],
    "sme": [_person("Kavya Menon", "kavya.menon@microlenz.example"),
            _person("Dr. R. Iyer", "r.iyer@microlenz.example")],
    "lead": [_person("Vikram Rao", "vikram.rao@microlenz.example")],
}), encoding="utf-8")

# No production connection, API keys, Redis or external AI. Unit tests can still
# be collected without PostgreSQL; DB fixtures fail explicitly if it is absent.
_socket_env = os.environ.get("MICROLENZ_TEST_PG_SOCKET", "")
_PG_URL = None
if _socket_env:
    socket = Path(_socket_env).resolve()
    if not socket.is_absolute() or not (socket / ".microlenz-regression").is_file() or not (socket / ".s.PGSQL.5432").is_socket():
        raise RuntimeError("Use the dedicated regression runner to provision PostgreSQL")
    _PG_URL = f"postgresql+asyncpg://ml_regression@/microlenz_regression?host={quote(str(socket), safe='')}&port=5432"

os.environ.update({
    "ENVIRONMENT": "test", "STORAGE_BACKEND": "supabase" if _PG_URL else "sqlite",
    "RAW_DB_URL": _PG_URL or f"sqlite+aiosqlite:///{_TMP / 'raw.db'}",
    "INCIDENT_DB_URL": _PG_URL or f"sqlite+aiosqlite:///{_TMP / 'incidents.db'}",
    "OVERVIEW_DB_URL": _PG_URL or f"sqlite+aiosqlite:///{_TMP / 'overview.db'}",
    "CLIENT_REGISTRY_FILE": str(_TMP / "clients.yml"),
    "ANALYST_ROSTER_FILE": str(_TMP / "analysts.yml"),
    "LLM_PROVIDER": "mock", "REDIS_URL": "", "AUTH_MODE": "dev", "RUN_PIPELINE_WORKER": "false",
    "ANALYSIS_QUEUE_MODE": "postgres", "SOURCE": "replay", "DEV_USER_OID": "oid-Anika",
    "DEV_USER_NAME": "Anika", "DEV_USER_EMAIL": "anika@microlenz.example",
    "DEV_USER_ROLES": '["SOC.Analyst"]', "RESTRICTED_READ_DB_URL": "",
    "RESTRICTED_WORKFLOW_WRITES": "false", "RESTRICTED_INGESTION": "false",
    "RAPID7_API_KEY": "", "RAPID7_REGION": "", "ANTHROPIC_API_KEY": "",
    "ANTHROPIC_EXTERNAL_ENABLED": "false", "ABUSEIPDB_API_KEY": "", "EMBEDDINGS_ENABLED": "false",
    "VAULT_KEY": Fernet.generate_key().decode(), "PSEUDONYM_KEY": "test-pseudonym-key",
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
def tenant_id():
    return TEST_TENANT


@pytest.fixture(scope="session")
def verified_source():
    # Real resolver sees an exact Rapid7Source instance and a synthetic allowed
    # organization. Do not construct the live connector or call fetch_new().
    from app.pipeline.sources.rapid7 import Rapid7Source
    source = object.__new__(Rapid7Source)
    source.allowed_tenants = {TEST_ORG}
    return source


@pytest.fixture(scope="session")
def verified_record():
    return lambda record: dict(record, tenant_id=TEST_ORG)


@pytest.fixture(scope="session")
async def stores():
    from sqlalchemy import text
    from app.db.base import get_stores
    from app.pipeline.orchestrator import seed_knowledge_if_empty
    if not _PG_URL:
        pytest.fail("DB integration tests require the dedicated local PostgreSQL regression runner")
    st = get_stores()
    try:
        async with st.incident_engine.begin() as conn:
            identity = (await conn.execute(text("SELECT current_database(), current_user, inet_server_addr() IS NULL"))).one()
            assert tuple(identity) == ("microlenz_regression", "ml_regression", True)
            assert (await conn.execute(text("SELECT count(*) FROM pg_tables WHERE schemaname='public'"))).scalar_one() == 0
            await conn.execute(text("CREATE TABLE public.soc_tenants (id uuid PRIMARY KEY, name text NOT NULL, active boolean NOT NULL DEFAULT true, created_at timestamptz NOT NULL DEFAULT now())"))
            await conn.execute(text("CREATE TABLE public.soc_tenant_memberships (tenant_id uuid REFERENCES public.soc_tenants(id), user_oid text NOT NULL, active boolean NOT NULL DEFAULT true, created_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY (tenant_id,user_oid))"))
            await conn.execute(text("INSERT INTO public.soc_tenants (id,name) VALUES (:id,:name)"), [
                {"id": TEST_TENANT, "name": "MicrolenZ Lab"}, {"id": OTHER_TENANT, "name": "Other regression tenant"},
            ])
            names = TEST_ROSTER + [f"A{i}" for i in range(1,11)] + ["Kavya Menon", "Dr. R. Iyer", "Vikram Rao"]
            await conn.execute(text("INSERT INTO public.soc_tenant_memberships (tenant_id,user_oid) VALUES (:tenant,:oid)"), [
                *[{"tenant": TEST_TENANT, "oid": f"oid-{name}"} for name in names],
                {"tenant": OTHER_TENANT, "oid": "oid-Outside"},
            ])
        await st.create_all()
        await seed_knowledge_if_empty()
        yield st
    finally:
        await st.dispose()
