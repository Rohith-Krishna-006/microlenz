"""Application settings (environment variables or .env). Every value has a safe local default."""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

BASE_DIR = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=BASE_DIR / ".env", env_file_encoding="utf-8", extra="ignore")

    app_name: str = "MicrolenZ SOC API"
    environment: Literal["development", "test", "production"] = "development"
    api_prefix: str = "/v1"
    cors_origins: list[str] = ["http://localhost:5173", "http://127.0.0.1:5173", "http://localhost:4173"]
    timezone: str = "Asia/Kolkata"

    # ---- Storage --------------------------------------------------------------
    # sqlite now; set to "supabase" and use postgresql+asyncpg:// URLs when Supabase is ready.
    storage_backend: Literal["sqlite", "supabase"] = "sqlite"
    # Restricted zone: raw incidents from extraction + the PII vault. The LLM path never reads this store.
    raw_db_url: str = f"sqlite+aiosqlite:///{BASE_DIR / 'data' / 'raw.db'}"
    # Incident store: masked incidents, analyses, SIRs, ticket history, playbooks, verdict events.
    incident_db_url: str = f"sqlite+aiosqlite:///{BASE_DIR / 'data' / 'incidents.db'}"
    # Overview store: rolling 24-hour SOC snapshots.
    overview_db_url: str = f"sqlite+aiosqlite:///{BASE_DIR / 'data' / 'overview.db'}"

    # Optional dedicated PostgreSQL login for migrated read paths only.
    # Leave empty until membership policies and restricted login are validated.
    restricted_read_db_url: str = ""
    restricted_workflow_writes: bool = False
    restricted_ingestion: bool = False

    # ---- Privacy --------------------------------------------------------------
    # Fernet key used to encrypt vault values and raw payloads. Generated into data/.vault_key if empty (dev only).
    vault_key: str = ""
    # HMAC key for pseudonyms used by the overview (incident refs, analyst ids).
    pseudonym_key: str = ""
    analyst_roster_file: Path = BASE_DIR / "config" / "analysts.yml"
    client_registry_file: Path = BASE_DIR / "config" / "clients.yml"
    # spaCy models used together for names/locations/organisations (union = fewer misses).
    ner_models: list[str] = ["en_core_web_sm", "en_core_web_lg"]

    # ---- Cache / live fan-out ------------------------------------------------
    # Empty = in-process fallback (single API instance). Set e.g. redis://localhost:6379/0 in deployments.
    redis_url: str = ""
    # Queue transport is independent of live pub/sub and overview caching.
    analysis_queue_mode: Literal["postgres", "redis"] = "postgres"
    analysis_queue_url_file: Path = BASE_DIR / ".redis-queue-url"
    analysis_queue_workers: int = Field(1, ge=1, le=3)

    # ---- Authentication (Microsoft Entra ID) ---------------------------------
    auth_mode: Literal["entra", "dev", "local"] = "dev"
    jwt_secret: str = ""
    jwt_issuer: str = "microlenz"
    entra_tenant_id: str = ""
    entra_client_id: str = ""  # API app registration (audience)
    entra_audience: str = ""  # optional explicit audience, e.g. api://<client-id>
    role_analyst: str = "SOC.Analyst"
    role_sme: str = "SOC.SME"
    role_lead: str = "SOC.Lead"
    role_admin: str = "SOC.Admin"
    role_manager: str = "SOC.Manager"
    role_service: str = "SOC.Pipeline"
    dev_user_name: str = "Anika"
    dev_user_email: str = "anika@microlenz.example"
    dev_user_oid: str = "00000000-0000-0000-0000-000000000001"
    dev_user_roles: list[str] = ["SOC.Analyst"]

    # ---- LLM (local Ollama now; hosted model with an API key later) ---------
    llm_provider: Literal["ollama", "mock", "anthropic"] = "ollama"
    anthropic_api_key: str = ""
    anthropic_model: str = "claude-sonnet-5-5"
    anthropic_max_tokens: int = 4096
    anthropic_external_enabled: bool = False
    ollama_base_url: str = "http://localhost:11434"
    ollama_model: str = "llama3.2:3b"
    overview_llm_model: str = "llama3.2:3b"
    llm_timeout_seconds: float = 120.0
    llm_temperature: float = 0.1

    # ---- Incident source ------------------------------------------------------
    source: Literal["replay", "rapid7"] = "replay"
    source_poll_seconds: int = 60
    replay_dir: Path = BASE_DIR / "data" / "replay"
    run_pipeline_worker: bool = True  # run source polling + overview scheduler inside the API process
    rapid7_region: str = ""  # e.g. "us", "eu", "ap" (to be confirmed)
    rapid7_api_key: str = ""
    rapid7_lookback_minutes: int = 60

    # ---- Retrieval ------------------------------------------------------------
    # Optional threat intel for enrichment (only public IPs are sent). Empty = off.
    abuseipdb_api_key: str = ""
    embeddings_enabled: bool = False  # True = add sentence-transformers similarity to BM25 (downloads a model once)
    embedding_model: str = "BAAI/bge-small-en-v1.5"
    new_type_case_threshold: float = Field(0.45, description="Below this best-case score (and no playbook) an incident is a new type")

    # ---- Overview -------------------------------------------------------------
    overview_interval_minutes: int = 30
    overview_window_hours: int = 24


@lru_cache
def get_settings() -> Settings:
    return Settings()
