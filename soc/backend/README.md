# MicrolenZ backend — SOC incident pipeline (L1 analyst)

FastAPI · Pydantic v2 · SQLAlchemy 2 async · SQLite now / Supabase (PostgreSQL) later · Redis live fan-out · Entra ID roles · Ollama (llama3.2:3b).

## Flow
```
Rapid7 (REST poll)  ->  normalise  ->  SOC gateway (non-SOC dropped)  ->  raw store (encrypted)
  -> reversible masking + vault (fail-closed check)  ->  XGBoost verdict + SHAP
  -> hybrid RAG over masked history (BM25 [+ embeddings], RRF)  ->  new type? draft playbook
  -> Ollama analysis on MASKED data only (prompt privacy check before, output validation after)
  -> incident store  ->  live event (SSE)  ->  24h overview (second masking: counts only)
```

## Privacy design
* Every personal value is replaced by a token: emails, IPs, phones, people, clients, usernames, hosts, internal URLs/domains, MACs, SIDs, GUIDs, user paths, secrets/JWTs/keys, card/SSN/Aadhaar/PAN/IBAN/bank/passport numbers, DOB, addresses, coordinates (regex + phonenumbers + spaCy sm+lg NER + client registry). Security indicators are kept: MITRE IDs, CVEs, hashes, incident IDs, timestamps, severity.
* Token → value map lives **only** in the raw store (`pii_vault`, Fernet-encrypted). It is never sent to the LLM. The analyst API detokenises for display.
* `assert_clean` fails closed: an incident that cannot be fully masked never reaches the LLM (ML verdict only).
* `check_prompt` re-scans every outgoing prompt; LLM output is validated (unknown tokens / PII scrubbed).
* The overview LLM sees only four integers; analysts appear as HMAC pseudonyms.

## Overview counts (24h, refreshed :00/:30 Asia/Kolkata and after every ingest batch)
* **TP / FP** – final verdicts decided in the window (analyst, SME, or auto-close).
* **New** – incidents received in the window with no playbook and no similar history.
* **Pending** – received in the window with no final verdict.

## Stores
| store | tables |
|---|---|
| raw (restricted) | raw_incidents (encrypted), pii_vault, rejected_records |
| incidents | incidents, analyses, ticket_events, verdict_events, playbooks, historical_cases, sir_reports, audit_log |
| overview | overview_snapshots |

## Run
```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt && python -m spacy download en_core_web_sm && python -m spacy download en_core_web_lg
cp .env.example .env          # LLM_PROVIDER=mock if Ollama is not running
ollama pull llama3.2:3b
uvicorn app.main:app --port 8000      # docs: http://localhost:8000/v1/docs
cp samples/rapid7_sample_incidents.json data/replay/   # replay 103 sample incidents
pytest                                 # 52 tests: PII leaks, gateway, auth, Ollama protocol, Redis
```

## API (/v1, every route role-checked)
`GET /analyst/workspace` · `GET /incidents/{id}` · `POST /incidents/{id}/claim|transfer|escalate|resolve|notes` · `GET /soc/overview` · `POST /soc/overview/refresh` · `GET /live/stream` (SSE) · `GET /playbooks` · `POST /playbooks/{id}/approve` (SME) · `POST /pipeline/ingest` (pipeline role).

## Open items
* **Rapid7 connector** – `app/pipeline/sources/rapid7.py` has a placeholder field mapping; finalise with the real API details.
* **Supabase** – set the three `*_DB_URL`s to `postgresql+asyncpg://…`, `STORAGE_BACKEND=supabase`, then `alembic -n raw upgrade head (then -n incidents, -n overview)`.
* **L2 SME page** – APIs for escalation and playbook approval exist; the page is not built.
* **Rotate the Gemini API key** that was in the hybrid-RAG zip's `.env` (not copied here).
