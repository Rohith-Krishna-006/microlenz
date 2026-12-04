"""Request/response models (Pydantic v2)."""
from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field


class TransferIn(BaseModel):
    to_name: str = Field(min_length=1, max_length=128)
    to_oid: str | None = None
    note: str = Field(min_length=1, max_length=2000)


class EscalateIn(BaseModel):
    """Escalate to a named SME or SOC lead. The incident then appears on that person's SME/Lead page."""
    to_role: Literal["SME", "Lead"] = "SME"
    to_email: str | None = Field(default=None, max_length=254)
    to_name: str | None = Field(default=None, max_length=128)
    urgency: Literal["Critical", "High", "Normal", "Medium", "Low"] = "High"
    reason: str = Field(min_length=1, max_length=2000)
    # Legacy free-text target ("SME / Senior Analyst"); used only when no person is chosen
    to: str | None = Field(default=None, max_length=128)


class ResolveIn(BaseModel):
    verdict: Literal["TP", "FP"]
    notes: str = Field(min_length=1, max_length=4000)


class ReopenIn(BaseModel):
    reason: str = Field(min_length=5, max_length=2000)


class NoteIn(BaseModel):
    text: str = Field(min_length=1, max_length=4000)


class IngestIn(BaseModel):
    """Push incidents into the pipeline (testing, or a Rapid7 webhook later)."""
    records: list[dict[str, Any]] = Field(min_length=1, max_length=500)


class IngestOut(BaseModel):
    created: list[str]
    rejected: int
    duplicates: int
    errors: list[str]


class OverviewOut(BaseModel):
    at: datetime
    slot: datetime
    next_update: datetime
    window_hours: int
    tp: int
    fp: int
    nw: int
    pend: int
    received: int
    lines: list[str]
    manual: bool
    generated_by: str


class WorkspaceOut(BaseModel):
    incidents: list[dict[str, Any]]
    notifications: list[dict[str, Any]] = []
    reports: list[dict[str, Any]] = []
    sirs: dict[str, Any] = {}
    shots: dict[str, Any] = {}


class PlaybookOut(BaseModel):
    id: str
    name: str
    applies_to: list[str]
    steps: list[str]
    reasoning: str
    status: str
    origin: str
    created_from_incident: str | None
