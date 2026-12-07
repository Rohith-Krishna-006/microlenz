"""Whole-SOC 24-hour overview - built from a projection with no personal data.

Where the numbers come from (all incidents from the source, all analysts):
  True Positives   incidents whose FINAL verdict is TP, decided in the window (analyst resolve or SME decision)
  False Positives  incidents whose FINAL verdict is FP, decided in the window (analyst, SME or auto-close)
  New incidents    incidents received in the window for which the RAG found no playbook and no similar case
  Pending          incidents received in the window that have no final verdict yet

The projection holds only: pseudonymous incident ref, timestamps, flags, verdicts and a pseudonymous analyst id.
No titles, descriptions, entities or names are read, and the LLM only receives the four counts.
"""
from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

from sqlalchemy import or_, select

from app.core.config import get_settings
from app.db.base import incident_session, overview_session
from app.db.models import Incident, OverviewSnapshot
from app.pipeline.llm import guard, prompts
from app.pipeline.llm.client import LlmError, get_client
from app.privacy.crypto import pseudonym
from app.services.live import get_bus

log = logging.getLogger(__name__)


async def _projection(since: datetime) -> list[dict]:
    """Second masking: only non-identifying columns, refs and analyst ids pseudonymised."""
    async with incident_session() as s:
        rows = (await s.execute(
            select(Incident.id, Incident.received_at, Incident.is_new_type, Incident.final_verdict, Incident.final_at,
                   Incident.final_by_oid, Incident.auto_closed)
            .where(or_(Incident.received_at >= since, Incident.final_at >= since))
        )).all()
    return [{
        "ref": pseudonym(r.id, "I"), "received_at": _aware(r.received_at), "new_type": bool(r.is_new_type),
        "final": r.final_verdict, "final_at": _aware(r.final_at),
        "decided_by": "system" if r.auto_closed else (pseudonym(r.final_by_oid, "A") if r.final_by_oid else None),
    } for r in rows]


def _count(rows: list[dict], since: datetime) -> tuple[dict[str, int], dict[str, dict[str, int]]]:
    decided = [r for r in rows if r["final"] and r["final_at"] and r["final_at"] >= since]
    received = [r for r in rows if r["received_at"] >= since]
    counts = {
        "true_positives": sum(r["final"] == "TP" for r in decided),
        "false_positives": sum(r["final"] == "FP" for r in decided),
        "new_incidents": sum(r["new_type"] for r in received),
        "pending": sum(r["final"] is None for r in received),
        "received": len(received),
    }
    per: dict[str, dict[str, int]] = {}
    for r in decided:
        who = r["decided_by"] or "unknown"
        d = per.setdefault(who, {"tp": 0, "fp": 0, "resolved": 0})
        d["resolved"] += 1
        d["tp" if r["final"] == "TP" else "fp"] += r["final"] in ("TP", "FP")
    return counts, per


def template_lines(c: dict[str, int]) -> list[str]:
    tp, fp, nw, pend = c["true_positives"], c["false_positives"], c["new_incidents"], c["pending"]
    return [
        f"{tp} security incident{'s' if tp != 1 else ''} validated as True Positive." if tp else "No security incidents validated as True Positive.",
        f"{fp} {'incident' if fp == 1 else 'incidents'} closed as False Positive." if fp else "No False Positives recorded.",
        ("1 new incident has been detected with no history and is awaiting first assessment." if nw == 1 else
         f"{nw} new incidents have been detected with no history and are awaiting first assessment.") if nw
        else "No new incident types detected since the last update.",
        f"{pend} security incident{'s' if pend != 1 else ''} pending further assessment." if pend else "No security incidents pending further assessment.",
    ]


def _slot(now: datetime) -> datetime:
    tz = ZoneInfo(get_settings().timezone)
    local = now.astimezone(tz)
    minute = 0 if local.minute < 30 else 30
    return local.replace(minute=minute, second=0, microsecond=0).astimezone(timezone.utc)


async def compute_snapshot(manual: bool = False, use_llm: bool = True) -> OverviewSnapshot:
    s = get_settings()
    now = datetime.now(timezone.utc)
    since = now - timedelta(hours=s.overview_window_hours)
    counts, per = _count(await _projection(since), since)
    llm_counts = {k: counts[k] for k in ("true_positives", "false_positives", "new_incidents", "pending")}
    lines, model = template_lines(counts), "template"
    if use_llm and s.llm_provider != "anthropic":
        try:
            prompt = prompts.overview_prompt(llm_counts, s.overview_window_hours)
            guard.check_prompt(prompt, [])
            reply = await get_client(s.overview_llm_model).chat_json(prompts.OVERVIEW_SYSTEM, prompt)
            checked = guard.validate_overview(reply.content, llm_counts)
            if checked:
                lines, model = checked, reply.model
            else:
                log.warning("Overview sentences from the LLM did not match the counts; using the template")
        except (LlmError, guard.PrivacyViolation) as exc:
            log.warning("Overview LLM unavailable (%s); using the template", exc)
    snap = OverviewSnapshot(generated_at=now, slot_start=_slot(now), window_hours=s.overview_window_hours, manual=manual,
                            true_positives=counts["true_positives"], false_positives=counts["false_positives"],
                            new_incidents=counts["new_incidents"], pending=counts["pending"], received=counts["received"],
                            by_analyst=per, lines=lines, llm_model=model)
    async with overview_session() as o:
        o.add(snap)
        await o.commit()
        await o.refresh(snap)
    await get_bus().publish("overview.updated", {"id": snap.id})
    return snap


async def latest_snapshot() -> OverviewSnapshot | None:
    async with overview_session() as o:
        return (await o.execute(select(OverviewSnapshot).order_by(OverviewSnapshot.generated_at.desc()).limit(1))).scalar_one_or_none()


async def run_scheduler() -> None:
    """Update on the hour and half hour (local time), plus once at start-up."""
    interval = get_settings().overview_interval_minutes * 60
    await asyncio.sleep(get_settings().source_poll_seconds + 5)  # let the first poll land first
    try:
        await compute_snapshot()
    except Exception:
        log.exception("Initial overview failed")
    while True:
        now = datetime.now(timezone.utc)
        nxt = _slot(now) + timedelta(seconds=interval)
        await asyncio.sleep(max(1.0, (nxt - now).total_seconds()))
        try:
            await compute_snapshot()
        except Exception:
            log.exception("Overview update failed")


def _aware(d: datetime | None) -> datetime | None:
    if d is None:
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
