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
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import func, select

from app.core.config import get_settings
from app.db.base import incident_session, raw_session
from app.db.models import (Analysis, HistoricalCase, Incident, Playbook, RawIncident, RejectedRecord, TicketEvent,
                           VerdictEvent)
from app.pipeline import classifier, enrichment, gateway, retrieval
from app.pipeline.llm import guard, prompts
from app.pipeline.llm.client import LlmError, get_client
from app.pipeline.normalize import to_canonical
from app.pipeline.sources.base import IncidentSource
from app.privacy.crypto import encrypt
from app.privacy.registry import get_registry
from app.privacy.tokenizer import MaskingError, mask_incident, strip_hint
from app.services import assignment, vault
from app.services.ids import next_incident_id
from app.services.live import get_bus

log = logging.getLogger(__name__)
_lock = asyncio.Lock()  # one incident at a time (SQLite writer; keeps ids sequential)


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


async def _process(record: dict[str, Any], source: IncidentSource) -> Outcome:
    timings: dict[str, float] = {}
    t = time.perf_counter()
    canonical = to_canonical(record, source.name)
    ref = str(canonical["source_ref"])

    # De-duplicate against both the incident store and earlier rejections
    async with raw_session() as rs:
        seen = (await rs.execute(select(RawIncident.id).where(RawIncident.source == source.name, RawIncident.source_ref == ref))).first()
        rejected = (await rs.execute(select(RejectedRecord.id).where(RejectedRecord.source == source.name, RejectedRecord.source_ref == ref))).first()
    if seen or rejected:
        return Outcome("duplicate", detail=ref)

    # 1. SOC gateway
    gw = await asyncio.to_thread(gateway.classify, canonical)
    timings["gateway"] = _ms(t)
    if not gw.is_soc:
        async with raw_session() as rs:
            rs.add(RejectedRecord(source=source.name, source_ref=ref, reason=gw.reason, soc_score=gw.soc_score))
            await rs.commit()
        return Outcome("rejected", detail=gw.reason)

    async with raw_session() as rs:
        incident_id = await next_incident_id(rs)
    received = datetime.now(timezone.utc)

    # 2. Raw store (restricted, encrypted)
    async with raw_session() as rs:
        rs.add(RawIncident(id=incident_id, source=source.name, source_ref=ref, received_at=received,
                           payload_encrypted=encrypt(json.dumps(record, default=str)),
                           gateway={"reason": gw.reason, "score": gw.soc_score, "signals": gw.signals, "passes": gw.passes}))
        await rs.commit()

    try:
        return await _analyse(record, source, canonical, ref, incident_id, received, gw, timings)
    except Exception as exc:
        log.exception("Pipeline stage failed for %s; incident kept for manual handling", incident_id)
        async with incident_session() as s:
            s.add(Incident(id=incident_id, source=source.name, source_ref=ref, source_url=source.link_for(record),
                           received_at=received, title="[WITHHELD]", description="Automatic analysis failed. Open the incident in the source system.",
                           severity=canonical.get("severity") or "Medium", product=canonical.get("product") or "",
                           status="New", ai_verdict="NR", pipeline_status="failed", masking_status="failed"))
            s.add(TicketEvent(incident_id=incident_id, text=f"Automatic analysis failed ({type(exc).__name__}); manual review required"))
            await s.commit()
        await get_bus().publish("incident.created", {"id": incident_id, "received_at": received.isoformat(), "verdict": "NR"})
        return Outcome("created", incident_id, detail="pipeline_failed")


async def _analyse(record, source, canonical, ref, incident_id, received, gw, timings) -> Outcome:
    # 3. Reversible masking (fail closed)
    t = time.perf_counter()
    masking_ok, masked, vault_map = True, None, {}
    try:
        res = await asyncio.to_thread(mask_incident, canonical, get_registry())
        masked, vault_map = res.masked, res.vault
    except MaskingError as exc:
        masking_ok = False
        log.error("Masking failed for %s (%s): held back from the LLM", incident_id, exc)
        masked = {k: ("[WITHHELD]" if isinstance(v, str) and k not in ("severity", "timestamp", "product") else v)
                  for k, v in canonical.items()}
    await vault.save(incident_id, vault_map)
    timings["masking"] = _ms(t)

    # 4. Enrichment (playbook checks the model was trained on), then the model verdict
    t = time.perf_counter()
    enr = await enrichment.enrich(canonical, str(masked.get("title") or ""))
    timings["enrichment"] = _ms(t)
    t = time.perf_counter()
    ml = await asyncio.to_thread(classifier.score, {**canonical, **enr.values}, masked, enr.verified)
    timings["model"] = _ms(t)

    # 5. Hybrid RAG over masked history
    t = time.perf_counter()
    playbooks, cases = await _knowledge()
    ctx = await asyncio.to_thread(retrieval.retrieve, masked, playbooks, cases)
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
                     "documents": [{"title": d["title"], "text": d["text"][:600]} for d in ctx.documents[:3]],
                     "new_incident_type": ctx.is_new_type}
        prompt = prompts.analysis_prompt(facts_incident, facts_ml, facts_ctx)
        try:
            guard.check_prompt(prompt, [(k, v) for k, v, _ in vault_map.values()])
            reply = await get_client().chat_json(prompts.ANALYSIS_SYSTEM, prompt)
            llm_model = reply.model
            allowed = {strip_hint(tok) for tok in vault_map}
            llm_content, llm_issues = guard.validate_analysis(reply.content, allowed)
            llm_content["_meta"] = {"latency_ms": reply.latency_ms, "prompt_tokens": reply.prompt_tokens,
                                    "completion_tokens": reply.completion_tokens}
        except guard.PrivacyViolation as exc:
            pipeline_status, llm_issues = "ml_only", [f"LLM call blocked: {exc}"]
            log.error("Privacy check blocked the LLM call for %s: %s", incident_id, exc)
        except LlmError as exc:
            pipeline_status, llm_issues = "ml_only", [str(exc)]
            log.warning("LLM unavailable for %s: %s", incident_id, exc)
    else:
        pipeline_status, llm_issues = "ml_only", ["Masking failed: incident held back from the LLM for manual review"]
    timings["llm"] = _ms(t)

    # 7. Persist incident, analysis, verdicts, history; new types get a draft playbook
    playbook_id = ctx.playbook["id"] if ctx.playbook else None
    async with incident_session() as s:
        if ctx.is_new_type:
            playbook_id = await _draft_playbook(s, incident_id, str(masked.get("title")), llm_content)
        inc = Incident(
            id=incident_id, source=source.name, source_ref=ref, source_url=source.link_for(record), received_at=received,
            raised_at=_parse_ts(canonical.get("timestamp")), title=str(masked.get("title") or ""),
            description=str(masked.get("description") or ""), masked_record=masked,
            client_token=strip_hint(masked["client"]) if str(masked.get("client") or "").startswith("[") else None,
            severity=canonical["severity"], product=canonical.get("product") or "",
            category=canonical.get("alert_category") or "", mitre=canonical.get("mitre_techniques") or "",
            status="New", ai_verdict=ml.verdict, ai_confidence=ml.p_true_positive,
            is_new_type=ctx.is_new_type, playbook_id=playbook_id, masking_status="ok" if masking_ok else "failed",
            pipeline_status=pipeline_status,
        )
        s.add(inc)
        s.add(Analysis(incident_id=incident_id, ml={**ml.__dict__, "enrichment": enr.findings}, retrieval=ctx.to_dict(), llm=llm_content,
                       llm_model=llm_model, guard={"llm_issues": llm_issues, "masking_ok": masking_ok,
                                                   "gateway": gw.reason}, timings_ms=timings))
        s.add(VerdictEvent(incident_id=incident_id, stage="ai", verdict=ml.verdict))
        source_name = "Rapid7 InsightIDR" if source.name == "rapid7" else "the incident source"
        s.add(TicketEvent(incident_id=incident_id, text=f"Incident received from {source_name} and classified (ticket)"))
        s.add(TicketEvent(incident_id=incident_id, kind="audit", text=f"AI verdict {ml.verdict} recorded (audit)"))
        if ctx.is_new_type:
            s.add(TicketEvent(incident_id=incident_id, text=f"New incident type: no history found; draft playbook {playbook_id} created for SME review"))
        # Round-robin: every incident goes to the next L1 analyst on the roster - including ones the system
        # auto-closes, so each analyst's dashboard counts them (they stay out of the work queue).
        analyst = await assignment.next_analyst(s)
        if analyst:
            inc.owner_oid, inc.owner_name, inc.assigned_at = analyst.oid or None, analyst.name, received
        if False and ml.verdict == "FP" and not ml.guardrail:
            inc.final_verdict, inc.final_at, inc.status, inc.auto_closed = "FP", received, "Resolved", True
            s.add(VerdictEvent(incident_id=incident_id, stage="auto_close", verdict="FP"))
            s.add(TicketEvent(incident_id=incident_id, text="Auto-closed as False Positive by the system (ticket)"))
            if analyst:
                s.add(TicketEvent(incident_id=incident_id,
                                  text=f"Recorded under {analyst.name} (round-robin queue); no analyst action required"))
        elif analyst:
            s.add(TicketEvent(incident_id=incident_id,
                              text=f"Assigned to {analyst.name} (round-robin queue)"))
        await s.commit()

    await get_bus().publish("incident.created", {"id": incident_id, "received_at": received.isoformat(),
                                                 "verdict": ml.verdict, "new_type": ctx.is_new_type,
                                                 "owner": inc.owner_name})
    log.info("Incident %s processed (%s, %s) in %s", incident_id, ml.verdict, pipeline_status, timings)
    return Outcome("created", incident_id)


async def _knowledge() -> tuple[list[dict], list[dict]]:
    async with incident_session() as s:
        pbs = [{"id": p.id, "name": p.name, "applies_to": p.applies_to, "steps": p.steps, "reasoning": p.reasoning,
                "status": p.status} for p in (await s.execute(select(Playbook))).scalars()]
        cases = [{"id": c.id, "title": c.title, "summary": c.summary, "steps_followed": c.steps_followed,
                  "outcome": c.outcome, "playbook_id": c.playbook_id} for c in (await s.execute(select(HistoricalCase))).scalars()]
    return pbs, cases


async def _draft_playbook(s, incident_id: str, masked_title: str, llm: dict) -> str:
    count = (await s.execute(select(func.count()).select_from(Playbook).where(Playbook.origin == "generated"))).scalar_one()
    pb_id = f"PB-NEW-{count + 1:04d}"
    steps = llm.get("recommended_steps") or ["Review the incident evidence", "Confirm with the affected party",
                                             "Contain if malicious", "Document the outcome"]
    s.add(Playbook(id=pb_id, name=masked_title, applies_to=[masked_title], steps=steps,
                   reasoning="Generated for a new incident type with no history. Requires SME review.",
                   status="draft", origin="generated", created_from_incident=incident_id))
    return pb_id


async def seed_knowledge_if_empty() -> None:
    async with incident_session() as s:
        if (await s.execute(select(func.count()).select_from(Playbook))).scalar_one():
            return
    playbooks, cases = await asyncio.to_thread(retrieval.seed_knowledge)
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
                if summary["created"]:
                    from app.services.overview import compute_snapshot
                    try:
                        await compute_snapshot()  # keep the 24h overview current after each ingest batch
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


