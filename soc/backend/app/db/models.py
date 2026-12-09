"""Database tables.

Naming: everything is an *incident* (never "alert"). Raw Rapid7 field names only appear inside
the encrypted raw payload.
"""
from __future__ import annotations

from datetime import datetime, timezone
from uuid import UUID

from sqlalchemy import JSON, Boolean, DateTime, Float, ForeignKey, Index, Integer, LargeBinary, String, Text, UniqueConstraint, Uuid
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import IncidentBase, OverviewBase, RawBase


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


# =============================================================================
# RAW STORE (restricted zone) - data extraction output + PII vault
# =============================================================================
class RawIncident(RawBase):
    """Original normalized incident as received from the source. Encrypted at rest."""

    __tablename__ = "raw_incidents"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)  # internal incident id, e.g. INC-20261203-0001
    source: Mapped[str] = mapped_column(String(32))  # rapid7 | replay
    source_ref: Mapped[str] = mapped_column(String(128), index=True)  # source system id (investigation/incident id)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    payload_encrypted: Mapped[bytes] = mapped_column(LargeBinary)
    gateway: Mapped[dict] = mapped_column(JSON, default=dict)  # classification details (no PII)

    __table_args__ = (UniqueConstraint("source", "source_ref", name="uq_raw_source_ref"),)


class VaultEntry(RawBase):
    """Token <-> real value map for one incident. Values encrypted; never sent to any LLM."""

    __tablename__ = "pii_vault"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_id: Mapped[str] = mapped_column(String(32), index=True)
    token: Mapped[str] = mapped_column(String(48))  # e.g. [IP_1]
    kind: Mapped[str] = mapped_column(String(24))  # IP, EMAIL, USER, PERSON, HOST, CLIENT, ...
    hint: Mapped[str | None] = mapped_column(String(32), nullable=True)  # non-identifying hint, e.g. external
    value_encrypted: Mapped[bytes] = mapped_column(LargeBinary)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    __table_args__ = (UniqueConstraint("incident_id", "token", name="uq_vault_incident_token"),)


class RejectedRecord(RawBase):
    """Records dropped by the SOC gateway (non-SOC). Content is not kept, only traceability."""

    __tablename__ = "rejected_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    source: Mapped[str] = mapped_column(String(32))
    source_ref: Mapped[str] = mapped_column(String(128), index=True)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    reason: Mapped[str] = mapped_column(Text)
    soc_score: Mapped[float] = mapped_column(Float, default=0.0)

    __table_args__ = (UniqueConstraint("source", "source_ref", name="uq_rejected_source_ref"),)


# =============================================================================
# INCIDENT STORE (Supabase "ticket store" later) - masked content only
# =============================================================================
class Incident(IncidentBase):
    __tablename__ = "incidents"

    tenant_id: Mapped[UUID | None] = mapped_column(Uuid, nullable=True)

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    source: Mapped[str] = mapped_column(String(32))
    source_ref: Mapped[str] = mapped_column(String(128))
    source_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    raised_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    # Masked content (tokens such as [USER_1]); unmasked only when served to an authorised analyst.
    title: Mapped[str] = mapped_column(Text)
    description: Mapped[str] = mapped_column(Text)
    masked_record: Mapped[dict] = mapped_column(JSON, default=dict)
    client_token: Mapped[str | None] = mapped_column(String(48), nullable=True)

    severity: Mapped[str] = mapped_column(String(16), default="Medium")
    product: Mapped[str] = mapped_column(String(64), default="")
    category: Mapped[str] = mapped_column(String(64), default="")
    mitre: Mapped[str] = mapped_column(String(128), default="")

    # Workflow
    status: Mapped[str] = mapped_column(String(32), default="New", index=True)
    owner_oid: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    owner_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    assigned_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    escalated_to: Mapped[str | None] = mapped_column(String(128), nullable=True)
    escalation: Mapped[dict | None] = mapped_column(JSON, nullable=True)

    # Verdicts: ai_* from the model; final_* from analyst / SME / auto-close.
    ai_verdict: Mapped[str] = mapped_column(String(4), default="NR")  # TP | FP | NR
    ai_confidence: Mapped[float] = mapped_column(Float, default=0.0)
    final_verdict: Mapped[str | None] = mapped_column(String(4), nullable=True, index=True)
    final_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, index=True)
    final_by_oid: Mapped[str | None] = mapped_column(String(64), nullable=True)
    auto_closed: Mapped[bool] = mapped_column(Boolean, default=False)

    is_new_type: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    playbook_id: Mapped[str | None] = mapped_column(String(48), nullable=True)
    masking_status: Mapped[str] = mapped_column(String(16), default="ok")  # ok | failed (LLM skipped)
    pipeline_status: Mapped[str] = mapped_column(String(16), default="analysed")  # analysed | ml_only | failed

    analyses: Mapped[list["Analysis"]] = relationship(back_populates="incident", cascade="all, delete-orphan")
    events: Mapped[list["TicketEvent"]] = relationship(back_populates="incident", cascade="all, delete-orphan", order_by="TicketEvent.at")

    __table_args__ = (UniqueConstraint("source", "source_ref", name="uq_incident_source_ref"),)


class Analysis(IncidentBase):
    """One pipeline run for an incident: ML verdict, retrieval context and LLM analysis (all masked)."""

    __tablename__ = "analyses"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    ml: Mapped[dict] = mapped_column(JSON, default=dict)
    retrieval: Mapped[dict] = mapped_column(JSON, default=dict)
    llm: Mapped[dict] = mapped_column(JSON, default=dict)
    llm_model: Mapped[str] = mapped_column(String(64), default="")
    guard: Mapped[dict] = mapped_column(JSON, default=dict)
    timings_ms: Mapped[dict] = mapped_column(JSON, default=dict)

    incident: Mapped[Incident] = relationship(back_populates="analyses")


class TicketEvent(IncidentBase):
    """Ticket history / audit line for an incident."""

    __tablename__ = "ticket_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), index=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    actor_oid: Mapped[str | None] = mapped_column(String(64), nullable=True)
    actor_name: Mapped[str] = mapped_column(String(128), default="System")
    kind: Mapped[str] = mapped_column(String(32), default="history")  # history | audit | note
    text: Mapped[str] = mapped_column(Text)

    incident: Mapped[Incident] = relationship(back_populates="events")


class VerdictEvent(IncidentBase):
    """Every verdict decision. The overview counts True/False Positives from these (no personal data)."""

    __tablename__ = "verdict_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), index=True)
    stage: Mapped[str] = mapped_column(String(16))  # ai | auto_close | analyst | sme
    verdict: Mapped[str] = mapped_column(String(4))  # TP | FP | NR
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    actor_oid: Mapped[str | None] = mapped_column(String(64), nullable=True)


class Playbook(IncidentBase):
    """Investigation playbooks. Generated ones start as drafts until an SME approves them."""

    __tablename__ = "playbooks"

    tenant_id: Mapped[UUID | None] = mapped_column(Uuid, nullable=True)

    id: Mapped[str] = mapped_column(String(48), primary_key=True)
    name: Mapped[str] = mapped_column(String(256))
    applies_to: Mapped[list] = mapped_column(JSON, default=list)
    steps: Mapped[list] = mapped_column(JSON, default=list)
    reasoning: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(String(16), default="approved", index=True)  # approved | draft
    origin: Mapped[str] = mapped_column(String(16), default="kb")  # kb | generated
    created_from_incident: Mapped[str | None] = mapped_column(String(32), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    approved_by_oid: Mapped[str | None] = mapped_column(String(64), nullable=True)


class HistoricalCase(IncidentBase):
    """Resolved incidents used as RAG history (masked). Seeded from the KB, grows with every resolution."""

    __tablename__ = "historical_cases"

    tenant_id: Mapped[UUID | None] = mapped_column(Uuid, nullable=True)

    id: Mapped[str] = mapped_column(String(48), primary_key=True)
    title: Mapped[str] = mapped_column(Text)
    summary: Mapped[str] = mapped_column(Text, default="")
    steps_followed: Mapped[list] = mapped_column(JSON, default=list)
    outcome: Mapped[str] = mapped_column(Text, default="")
    verdict: Mapped[str | None] = mapped_column(String(4), nullable=True)
    playbook_id: Mapped[str | None] = mapped_column(String(48), nullable=True)
    origin: Mapped[str] = mapped_column(String(16), default="kb")  # kb | resolved_incident
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class SirReport(IncidentBase):
    __tablename__ = "sir_reports"

    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), primary_key=True)
    content: Mapped[dict] = mapped_column(JSON, default=dict)  # masked sections
    status: Mapped[str] = mapped_column(String(16), default="draft")  # draft | final | sent
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AuditLog(IncidentBase):
    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    actor_oid: Mapped[str | None] = mapped_column(String(64), nullable=True)
    actor_name: Mapped[str] = mapped_column(String(128), default="System")
    category: Mapped[str] = mapped_column(String(32))
    action: Mapped[str] = mapped_column(String(128))
    target: Mapped[str] = mapped_column(String(128))
    outcome: Mapped[str] = mapped_column(String(16), default="Completed")


Index("ix_incident_final_window", Incident.final_verdict, Incident.final_at)


# =============================================================================
# OVERVIEW STORE - rolling 24-hour snapshots (counts only, no personal data)
# =============================================================================
class OverviewSnapshot(OverviewBase):
    __tablename__ = "overview_snapshots"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    generated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    slot_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    window_hours: Mapped[int] = mapped_column(Integer, default=24)
    manual: Mapped[bool] = mapped_column(Boolean, default=False)
    true_positives: Mapped[int] = mapped_column(Integer, default=0)
    false_positives: Mapped[int] = mapped_column(Integer, default=0)
    new_incidents: Mapped[int] = mapped_column(Integer, default=0)
    pending: Mapped[int] = mapped_column(Integer, default=0)
    received: Mapped[int] = mapped_column(Integer, default=0)
    by_analyst: Mapped[dict] = mapped_column(JSON, default=dict)  # {pseudonym: {tp, fp, resolved}}
    lines: Mapped[list] = mapped_column(JSON, default=list)  # sentences written by the LLM from the counts
    llm_model: Mapped[str] = mapped_column(String(64), default="")


class AssignmentCursor(IncidentBase):
    """Round-robin position: the roster index of the analyst who received the last incident."""

    __tablename__ = "assignment_cursor"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    position: Mapped[int] = mapped_column(Integer, default=-1)
    last_oid: Mapped[str | None] = mapped_column(String(64), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)
