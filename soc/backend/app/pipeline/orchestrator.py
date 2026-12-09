"""The incident pipeline, end to end, for one source record.

  source record
    -> normalise                      (canonical fields)
    -> SOC gateway                    (non-SOC: dropped, only id + reason kept)
    -> raw store                      (encrypted original - restricted zone)
    -> reversible masking + vault     (fail-closed boundary check)
    -> model verdict (TP/FP/NR)       (features from the trusted zone, TreeSHAP explanation)
    -> hybrid RAG over masked history (playbook, similar cases, documents; detects NEW incident types)
    -> LLM analysis on masked data    (prompt privacy check before the call, output validated after)
    -> incident store                 (masked incident, analysis, verdict events, ticket history)
    -> new type: draft playbook       (steps from the LLM, awaiting SME approval)
    -> live event                     (front end refreshes)
"""
from __future__ import annotations

import asyncio
import json
import logging
import time
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import func, select, text, update

from app.core.config import get_settings
from app.db.base import incident_session, raw_session, get_stores
from app.services.restricted_writes import worker_write
from app.services.restricted_ingestion import ingestion_write, duplicate_or_raw
from app.db.models import (Analysis, HistoricalCase, Incident, Playbook, RawIncident, RejectedRecord, TicketEvent,
                           VerdictEvent, VaultEntry)
from app.pipeline import classifier, enrichment, gateway, retrieval
from app.pipeline.llm import guard, prompts
from app.pipeline.llm.client import LlmError, get_client
from app.pipeline.normalize import to_canonical
from app.pipeline.sources.base import IncidentSource
from app.privacy.crypto import encrypt, decrypt
from app.privacy.registry import get_registry
from app.privacy.tokenizer import MaskingError, mask_incident, strip_hint
from app.services import assignment, vault
from app.services.tenant_access import active_tenant_for_incident
from app.services.tenant_knowledge import ORIGIN, load_knowledge, scoped, restricted_incident_knowledge
from app.privacy.tokenizer import TOKEN_RE
from app.services.live import get_bus

log = logging.getLogger(__name__)
_lock = asyncio.Lock()  # serialize ingestion and ID allocation
_compute_lock = threading.Lock()  # model, NER and RAG caches are shared in this process


def _locked_compute(fn, *args, **kwargs):
    with _compute_lock:
        return fn(*args, **kwargs)


async def _compute(fn, *args, **kwargs):
    return await asyncio.to_thread(_locked_compute, fn, *args, **kwargs)


@dataclass
class Outcome:
    status: str  # created | duplicate | rejected | error
    incident_id: str | None = None
    detail: str = ""


async def process_record(record: dict[str, Any], source: IncidentSource) -> Outcome:
    async with _lock:
        try:
            return await _process(record, source)
        except Exception as exc:  # never lose the loop because of one record
            log.exception("Pipeline failed for a %s record", source.name)
            return Outcome("error", detail=f"{type(exc).__name__}: {exc}")


def _require_shared_db():
    settings = get_settings()
    if settings.storage_backend != "supabase" or str(settings.raw_db_url) != str(settings.incident_db_url):
        raise RuntimeError("Demo queue requires raw and incident stores on the same PostgreSQL database")


async def _notify(kind, data):
    try:
        await get_bus().publish(kind, data)
    except Exception:
        log.exception("Live notification failed; committed incident remains available")


async def _process(record: dict[str, Any], source: IncidentSource) -> Outcome:
    _require_shared_db()
    canonical = to_canonical(record, source.name)
    ref = str(canonical["source_ref"])
    # Do not classify, enrich or call an LLM on the ingestion path.
    # Check existing records before masking repeated Rapid7 polls.
    if not get_settings().restricted_ingestion:
        async with incident_session() as s:
            duplicate = await duplicate_or_raw(s, source.name, ref)
            if duplicate:
                status, existing_id = duplicate
                return Outcome(status, existing_id, "Legacy raw-only record: reconcile before reimport" if status == "error" else "")
    masking_ok = True
    try:
        res = await _compute(mask_incident, canonical, get_registry())
        masked, vault_map = res.masked, res.vault
    except Exception as exc:
        masking_ok = False
        log.warning(
            "Initial masking failed (%s); incident details withheld",
            type(exc).__name__
        )
        masked, vault_map = {}, {}
    received = datetime.now(timezone.utc)
    # Same DB, same transaction: no raw-only gap on new ingestions.
    async with ingestion_write(source, record, ref) as (s, tenant_id, incident_id, duplicate):
        if duplicate:
            status, existing_id = duplicate
            return Outcome(status, existing_id, "Legacy raw-only record: reconcile before reimport" if status == "error" else "")
        inc = Incident(id=incident_id, tenant_id=tenant_id, source=source.name, source_ref=ref,
                       source_url=source.link_for(record), received_at=received,
                       raised_at=_parse_ts(canonical.get("timestamp")),
                       title=str(masked.get("title") or "[WITHHELD] Security alert received"),
                       description=str(masked.get("description") or "Details withheld pending privacy review."),
                       masked_record=masked,
                       client_token=strip_hint(masked["client"]) if str(masked.get("client") or "").startswith("[") else None,
                       severity=canonical["severity"], product=canonical.get("product") or "",
                       category=str(masked.get("alert_category") or "")[:64],
                       mitre=str(masked.get("mitre_techniques") or "")[:128],
                       status="New", ai_verdict="NR", ai_confidence=0.0,
                       masking_status="ok" if masking_ok else "failed",
                       pipeline_status=("pending" if masking_ok else "failed") if tenant_id is not None else "review")
        analyst = await assignment.next_analyst(s, tenant_id, scoped_cursor=True) if get_settings().restricted_ingestion else await assignment.next_analyst(s, tenant_id)
        if analyst:
            inc.owner_oid, inc.owner_name, inc.assigned_at = analyst.oid or None, analyst.name, received
        s.add(inc)
        await s.flush()
        s.add(RawIncident(id=incident_id, source=source.name, source_ref=ref,
                          received_at=received, payload_encrypted=encrypt(json.dumps(record, default=str)), gateway={}))
        for token, (kind, value, hint) in vault_map.items():
            s.add(VaultEntry(incident_id=incident_id, token=strip_hint(token), kind=kind,
                             hint=hint, value_encrypted=encrypt(value)))
        s.add(TicketEvent(incident_id=incident_id, text=("Alert received; AI analysis queued" if masking_ok else "Alert received; privacy review required") if tenant_id is not None else "Alert received; tenant provenance review required"))
        owner = inc.owner_name
    await _notify("incident.created", {"id": incident_id, "received_at": received.isoformat(), "owner": owner})
    return Outcome("created", incident_id, ("queued" if masking_ok else "privacy_review") if tenant_id is not None else "tenant_review")


async def run_analysis_worker():
    """Single API process only. Incident status is the durable queue."""
    _require_shared_db()
    while True:
        try:
            async with incident_session() as s:
                await s.execute(
                    update(Incident)
                    .where(Incident.pipeline_status == "analysing")
                    .values(pipeline_status="pending")
                )
                await s.commit()

            log.info("Analysis worker recovery completed")
            break

        except asyncio.CancelledError:
            raise

        except Exception as exc:
            log.warning(
                "Analysis worker startup recovery failed (%s); retrying",
                type(exc).__name__
            )
            await asyncio.sleep(10)

    while True:
        incident_id = None
        try:
            async with incident_session() as s:
                inc = (await s.execute(select(Incident).where(Incident.pipeline_status == "pending", Incident.masking_status == "ok")
                        .order_by(Incident.received_at, Incident.id).limit(1).with_for_update(skip_locked=True))).scalar_one_or_none()
                if inc:
                    incident_id = inc.id
                    inc.pipeline_status = "analysing"
                    await s.commit()
            if not incident_id:
                await asyncio.sleep(1)
                continue
            await execute_claimed_incident(incident_id)
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("Analysis worker error for %s", incident_id)
            if incident_id:
                try:
                    async with incident_session() as s:
                        inc = await s.get(Incident, incident_id)
                        if inc and inc.pipeline_status == "analysing":
                            attempts = (await s.execute(select(func.count()).select_from(TicketEvent).where(
                                TicketEvent.incident_id == incident_id, TicketEvent.text == "AI analysis attempt failed"))).scalar_one()
                            s.add(TicketEvent(incident_id=incident_id, text="AI analysis attempt failed"))
                            inc.pipeline_status = "pending" if attempts < 2 else "failed"
                            await s.commit()
                    await _notify("incident.updated", {"id": incident_id})
                except Exception:
                    log.exception("Could not record analysis failure; restart recovers analysing jobs")
            await asyncio.sleep(5)


async def execute_claimed_incident(incident_id: str):
    """Process an already claimed incident; caller owns retries and recovery."""
    await _notify("incident.updated", {"id": incident_id})
    async with worker_write(incident_id) as s:
        inc = await s.get(Incident, incident_id)
        if not inc or inc.masking_status != "ok" or inc.pipeline_status != "analysing":
            raise RuntimeError("Incident is not eligible for analysis")
        if await active_tenant_for_incident(s, incident_id) is None:
            raise RuntimeError("Incident tenant provenance unavailable")
        raw = await s.get(RawIncident, incident_id)
        record = json.loads(decrypt(raw.payload_encrypted))
        canonical = to_canonical(record, inc.source)
        masked = inc.masked_record
        entries = (await s.execute(select(VaultEntry).where(VaultEntry.incident_id == incident_id))).scalars().all()
        vault_map = {e.token: (e.kind, decrypt(e.value_encrypted), e.hint) for e in entries}
        received = inc.received_at
        source_name, ref = inc.source, inc.source_ref
    gw = await _compute(gateway.classify, canonical)
    if not gw.is_soc:
        # Keep source alerts visible, even if the gateway is uncertain.
        async with worker_write(incident_id) as s:
            inc = await s.get(Incident, incident_id, with_for_update=True)
            if inc.pipeline_status != "analysing":
                raise RuntimeError("Incident claim changed")
            inc.pipeline_status = "review"
            s.add(TicketEvent(incident_id=incident_id, text="SOC gateway did not confirm relevance; manual review required"))
    else:
        await _analyse(record, source_name, canonical, ref, incident_id, received, gw, {}, masked, vault_map)
    await _notify("incident.updated", {"id": incident_id})


async def _analyse(record, source_name, canonical, ref, incident_id, received, gw, timings, masked, vault_map) -> Outcome:
    masking_ok = True  # ingestion only queues successfully masked records
    from app.privacy.tokenizer import assert_clean
    await _compute(assert_clean, masked, vault_map, get_registry())

    # 4. Enrichment (playbook checks the model was trained on), then the model verdict
    t = time.perf_counter()
    from app.services.tenant_access import active_tenant_for_incident
    async with incident_session() as scope_session:
        tenant_id = await active_tenant_for_incident(scope_session, incident_id)
    if tenant_id is None:
        raise RuntimeError("Incident tenant provenance unavailable")
    enr = await enrichment.enrich(canonical, str(masked.get("title") or ""), tenant_id=tenant_id)
    timings["enrichment"] = _ms(t)
    t = time.perf_counter()
    ml = await _compute(classifier.score, {**canonical, **enr.values}, masked, enr.verified)
    timings["model"] = _ms(t)

    # 5. Hybrid RAG over masked history
    t = time.perf_counter()
    restricted = get_stores().restricted_reads
    if restricted is not None:
        pbs, cases = await restricted_incident_knowledge(restricted, incident_id, tenant_id)
    else:
        async with incident_session() as s:
            pbs, cases = await load_knowledge(s, tenant_id)
    ctx = await _compute(retrieval.retrieve, masked, pbs, cases, include_documents=False)
    timings["retrieval"] = _ms(t)

    # 6. LLM analysis (masked prompt only)
    t = time.perf_counter()
    llm_content, llm_issues, llm_model, pipeline_status = {}, [], "", "analysed"
    if masking_ok:
        facts_incident = {k: masked.get(k) for k in ("title", "description", "severity", "product", "alert_category",
                                                    "mitre_techniques", "affected_user", "affected_device", "source_ip",
                                                    "recipient_email", "url", "client", "timestamp")}
        facts_ml = {"verdict": ml.verdict, "p_true_positive": ml.p_true_positive, "confidence": ml.confidence,
                    "reasoning": ml.reasoning, "auto_close_blocked": ml.guardrail,
                    "enrichment_findings": [f"{f['label']} ({f['source']}): {f['value']}" for f in enr.findings],
                    "drivers_toward_tp": [d.get("label") for d in ml.explanation.get("drivers_toward_true_positive", [])],
                    "drivers_toward_fp": [d.get("label") for d in ml.explanation.get("drivers_toward_false_positive", [])]}
        facts_ctx = {"playbook": ctx.playbook and {"id": ctx.playbook["id"], "name": ctx.playbook["name"],
                                                   "steps": ctx.playbook["steps"], "status": ctx.playbook.get("status")},
                     "similar_cases": [{k: c[k] for k in ("title", "summary", "steps_followed", "outcome")} for c in ctx.cases],
                     "documents": [{"title": d["title"], "text": d["text"][:350]} for d in ctx.documents[:2]],
                     "new_incident_type": ctx.is_new_type}
        prompt = prompts.analysis_prompt(facts_incident, facts_ml, facts_ctx)
        try:
            await _compute(guard.check_prompt, prompt, [(k, v) for k, v, _ in vault_map.values()])
            if get_settings().llm_provider == "anthropic":
                from app.pipeline.llm.external_privacy import (
                    EXTERNAL_SYSTEM, build_external_prompt
                )
                external_prompt = build_external_prompt(
                    facts_incident, facts_ml, facts_ctx,
                    enrichment=enr.findings
                )
                reply = await get_client().chat_json(
                    EXTERNAL_SYSTEM, external_prompt
                )
            else:
                reply = await get_client().chat_json(
                    prompts.ANALYSIS_SYSTEM, prompt
                )
            llm_model = reply.model
            allowed = (
                set() if get_settings().llm_provider == "anthropic"
                else {strip_hint(tok) for tok in vault_map}
            )
            llm_content, llm_issues = await _compute(guard.validate_analysis, reply.content, allowed)
            llm_content["_meta"] = {"latency_ms": reply.latency_ms, "prompt_tokens": reply.prompt_tokens,
                                    "completion_tokens": reply.completion_tokens}
        except guard.PrivacyViolation as exc:
            pipeline_status, llm_issues = "ml_only", ["LLM call blocked by privacy validation"]
            log.error("Privacy check blocked the LLM call for %s (%s)", incident_id, type(exc).__name__)
        except LlmError as exc:
            pipeline_status, llm_issues = "ml_only", [str(exc)]
            log.warning("LLM unavailable for %s: %s", incident_id, exc)
    else:
        pipeline_status, llm_issues = "ml_only", ["Masking failed: incident held back from the LLM for manual review"]
    timings["llm"] = _ms(t)

    # 7. Persist incident, analysis, verdicts, history; new types get a draft playbook
    playbook_id = ctx.playbook["id"] if ctx.playbook else None
    async with worker_write(incident_id) as s:
        inc = await s.get(Incident, incident_id, with_for_update=True)
        if inc.pipeline_status != "analysing":
            return Outcome("duplicate", incident_id)
        if await active_tenant_for_incident(s, incident_id) != tenant_id:
            raise RuntimeError("Incident tenant changed during analysis")
        if ctx.is_new_type:
            playbook_id = await _draft_playbook(s, incident_id, str(masked.get("title")), llm_content, tenant_id)
        # Only update AI fields; preserve manual verdict, owner and workflow status.
        inc.ai_verdict = ml.verdict
        inc.ai_confidence = ml.p_true_positive
        inc.is_new_type = ctx.is_new_type
        inc.playbook_id = playbook_id
        inc.pipeline_status = pipeline_status
        s.add(Analysis(incident_id=incident_id, ml={**ml.__dict__, "enrichment": enr.findings}, retrieval=ctx.to_dict(), llm=llm_content,
                       llm_model=llm_model, guard={"llm_issues": llm_issues, "masking_ok": masking_ok,
                                                   "gateway": gw.reason, "tenant_scope_v1": str(tenant_id)}, timings_ms=timings))
        s.add(VerdictEvent(incident_id=incident_id, stage="ai", verdict=ml.verdict))
        source_label = "Rapid7 InsightIDR" if source_name == "rapid7" else "the incident source"
        s.add(TicketEvent(incident_id=incident_id, text=f"Incident from {source_label} analysed (ticket)"))
        s.add(TicketEvent(incident_id=incident_id, kind="audit", text=f"AI verdict {ml.verdict} recorded (audit)"))
        if ctx.is_new_type:
            s.add(TicketEvent(incident_id=incident_id, text=f"New incident type: no history found; draft playbook {playbook_id} created for SME review"))

    log.info("Incident %s processed (%s, %s) in %s", incident_id, ml.verdict, pipeline_status, timings)
    return Outcome("created", incident_id)


async def _draft_playbook(s, incident_id: str, masked_title: str, llm: dict, tenant_id) -> str:
    # Never reuse a legacy draft or its content. Reusable text must not contain incident-local tokens.
    pb_id = f"PB-T1-{incident_id}"
    existing = await s.get(Playbook, pb_id)
    if existing:
        verified = (await s.execute(scoped(Playbook, tenant_id).where(Playbook.id == pb_id))).scalar_one_or_none()
        if verified is None or existing.created_from_incident != incident_id:
            raise RuntimeError("Draft playbook identity collision")
        return pb_id
    title = TOKEN_RE.sub("[entity]", masked_title)[:256]
    # Generic review steps are deliberately used instead of copying incident-specific LLM output.
    steps = ["Review the incident evidence", "Confirm with the affected party",
             "Contain if malicious", "Document the outcome"]
    s.add(Playbook(id=pb_id, tenant_id=tenant_id, name=title, applies_to=[title], steps=steps,
                   reasoning="Generated for a new incident type. Requires SME review.",
                   status="draft", origin=ORIGIN, created_from_incident=incident_id))
    await s.flush()
    return pb_id


async def seed_knowledge_if_empty() -> None:
    async with incident_session() as s:
        if (await s.execute(select(func.count()).select_from(Playbook))).scalar_one():
            return
    playbooks, cases = await _compute(retrieval.seed_knowledge)
    async with incident_session() as s:
        for pb in playbooks:
            s.add(Playbook(**pb))
        for c in cases:
            s.add(HistoricalCase(**c))
        await s.commit()
    log.info("Seeded %d playbooks and %d historical cases", len(playbooks), len(cases))


async def poll_once(source: IncidentSource) -> list[Outcome]:
    records = await source.fetch_new()
    return [await process_record(r, source) for r in records]


async def run_poller(source: IncidentSource) -> None:
    interval = get_settings().source_poll_seconds
    while True:
        try:
            outcomes = await poll_once(source)
            if outcomes:
                summary = {k: sum(o.status == k for o in outcomes) for k in ("created", "rejected", "duplicate", "error")}
                log.info("Source %s: %s", source.name, summary)
                if summary["created"] and not get_settings().restricted_workflow_writes and not get_settings().restricted_ingestion:
                    from app.services.overview import compute_snapshot
                    try:
                        await compute_snapshot(use_llm=False)  # fast counts; no LLM on ingestion path
                    except Exception:
                        log.exception("Overview refresh after ingest failed")
        except Exception:
            log.exception("Polling %s failed", source.name)
        await asyncio.sleep(interval)


def _ms(t: float) -> float:
    return round((time.perf_counter() - t) * 1000, 1)


def _parse_ts(v: Any) -> datetime | None:
    try:
        return datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        return None


