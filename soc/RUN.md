# MicrolenZ — how to run and test (backend + analyst front end)

```
microlenz/
  backend/    FastAPI pipeline: Rapid7 -> SOC gateway -> masking -> model -> RAG -> Ollama -> round-robin -> UI
  frontend/   React analyst app (demo mode or live mode against the backend)
  start-backend.sh  start-frontend.sh  send-test-incidents.sh
```

## Windows (PowerShell or Command Prompt)
Needs Python 3.11+ (`python --version`) and Node 20.19+ (`node --version`). In the `microlenz` folder:
```
.\setup-windows.bat          # one time (about 5-10 min; downloads the language models)
.\start-backend.bat          # window 1 - wait for "MicrolenZ API ready"
.\start-frontend.bat         # window 2 - then open http://localhost:5173
.\send-test-incidents.bat    # window 3 - sends the 8 example incidents
```

## 1. One-time setup (Mac / Linux)
Needs **Python 3.11+**, **Node 20.19+**. Optional: **Ollama** (local LLM) and **Redis**.

```bash
# backend
cd backend
python -m venv .venv && source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python -m spacy download en_core_web_sm
python -m spacy download en_core_web_lg
cp .env.example .env
#   no Ollama yet?  set LLM_PROVIDER=mock in .env (everything else works the same)
#   with Ollama:    ollama pull llama3.2:3b   (LLM_PROVIDER=ollama)
#   no Redis?       leave REDIS_URL empty (live updates then run in-process)

# front end
cd ../frontend && npm install
```

## 2. Start
```bash
./start-backend.sh      # API on http://localhost:8000  (docs: http://localhost:8000/v1/docs)
./start-frontend.sh     # analyst app on http://localhost:5173 in LIVE mode (real backend data)
```
First start takes ~1–2 minutes (it builds the masked search index once, then caches it).
`cd frontend && npm run dev` starts the old **demo mode** (built-in sample data, no backend).

## 3. Send example incidents and watch them arrive
```bash
./send-test-incidents.sh                        # all 8 examples in backend/samples/test_incidents/
./send-test-incidents.sh 01_credential_phishing.json
./send-test-incidents.sh --random 10            # 10 real Rapid7 incidents from the sample set
```
Within ~5 seconds each incident goes through the whole pipeline and appears on screen:

| example | expected result |
|---|---|
| 01 Credential phishing (text only) | Needs Review ~0.57: "user clicked" read from the text; needs threat intel to be sure |
| 02 Impossible travel (text only) | Needs Review ~0.49: new location read from the text; needs IP reputation / travel info |
| 03 HVAC firmware push | Needs Review, **new incident type** (no history) → draft playbook for SME approval |
| 04 Failed logins then success (text only) | **True Positive ~0.74**: "then a successful sign-in" read from the text, Brute Force playbook |
| 05 Printer out of paper | **dropped** by the SOC gateway (not a security incident) |
| 06 Brute force + threat intel | **True Positive ~0.97–0.99** (Tor exit, reputation 92, suspicious activity after sign-in) |
| 07 Phishing + threat intel | **True Positive ~0.87** (new sender, 2-day-old domain, SPF/DKIM fail, user clicked) |
| 08 Benign travel + context | **False Positive ~0.00 → auto-closed**, no analyst needed (known IP, approved trip, clean reputation) |

Expected queue after `send-test-incidents.bat` (all 8): 7 incidents (the printer one is dropped); 08 is auto-closed
and not assigned; the other 6 rotate Anika → Rahul → Meera → Anika → Rahul → Meera.

### Why some verdicts are "Needs Review"
The model was trained on ~31 **enrichment checks** (IP reputation, Tor/VPN, sender-domain age, sandbox verdict,
"user clicked", "suspicious activity after sign-in", similar incidents in 30 days …). The pipeline fills them from:
1. the **source record** (Rapid7 / SOAR fields with the same names),
2. **threat intel** (optional: `ABUSEIPDB_API_KEY` in `.env`; only public attacker IPs are sent),
3. **incident history** (similar incidents in the last 30 days),
4. **explicit statements in the incident text** ("clicked the link", "then a successful sign-in").

With real evidence the model decides immediately (06–08). With only the raw text it stays in Needs Review, and an
incident is **never auto-closed as False Positive on text alone** – that needs evidence from the source or threat intel.

To create your own example: copy any JSON in `backend/samples/test_incidents/`, change the text, and send it.

## 4. Round-robin queue
Analysts are listed in `backend/config/analysts.yml` **in rotation order**. Incident 1 → first analyst,
incident 2 → second, … incident N+1 → first again. The position is saved in the database, so it continues
after a restart. `active: false` skips someone (off shift / leave). Edits apply to the next incident.
Auto-closed False Positives need no analyst, so they are not assigned and do not use a turn.
Each analyst gets an "INC-… assigned to you" notification on the bell and sees the incident in **My Queue**.

**See another analyst's screen (dev mode):** stop the backend and start it with
`DEV_USER_NAME=Rahul DEV_USER_OID=00000000-0000-0000-0000-000000000002 DEV_USER_EMAIL=rahul@microlenz.example ./start-backend.sh`,
and set `VITE_DEFAULT_ANALYST_NAME=Rahul` in `frontend/apps/analyst/.env.live`.
In production, Microsoft Entra sign-in decides who is who (AUTH_MODE=entra).

## 5. Escalation to an SME or Lead
**Escalate to SME / Lead** → choose **SME / Senior Analyst** or **SOC Lead**, then the **person**
(name · e-mail · shift, from the `sme:` and `lead:` lists in `analysts.yml`).
The incident is routed by that person's **e-mail** (their Entra sign-in) and stored with their name, e-mail and
Entra object id. `GET /v1/sme/escalations` returns exactly the incidents escalated to the signed-in SME/lead,
which is the data the SME/Lead page will use. Once Microsoft Graph is connected, the same e-mail will receive the Mail/Teams notice.

## 6. Tests
```bash
cd backend && source .venv/bin/activate && pytest        # 59 tests
```
They cover:
- no personal value ever in an LLM prompt (all samples)
- every personal-data kind masked
- the gateway
- Entra token checks and roles
- the Ollama protocol
- Redis live updates
- the round-robin rotation
- escalation routing

## 7. Reset to a clean state
Stop the backend, then delete `backend/data/raw.db`, `backend/data/incidents.db` and `backend/data/overview.db`
(keep `data/rag_index/` so the search index doesn't need rebuilding). Start it again.

## Notes
- **Rapid7:** set `SOURCE=rapid7` plus `RAPID7_REGION` and `RAPID7_API_KEY` in `.env` once the API details are final. The field mapping in `app/pipeline/sources/rapid7.py` still needs confirming.
- **Supabase:** put the three `postgresql+asyncpg://` URLs in `.env`, set `STORAGE_BACKEND=supabase`, then run `alembic -n raw upgrade head`, `-n incidents`, `-n overview`.
- **Privacy:** the token→value map stays in the encrypted raw store and is never sent to the LLM. Every prompt is re-scanned before sending; a prompt that still contains personal data is blocked and the incident keeps its model verdict only.
