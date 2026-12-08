"""Incident ownership controls for the existing single-lab deployment.
Not a substitute for tenant membership and database isolation.
"""
from fastapi import HTTPException
from app.core.config import get_settings


def can_access(incident, user):
    if not user.oid:
        return False
    s = get_settings()
    if not user.has(s.role_analyst, s.role_sme, s.role_lead):
        return False
    if incident.owner_oid == user.oid:
        return True
    escalation = incident.escalation or {}
    role = {"SME": s.role_sme, "Lead": s.role_lead}.get(escalation.get("to_role"))
    return bool(role and user.has(role) and escalation.get("to_oid") == user.oid)


def require_access(incident, user):
    if not can_access(incident, user):
        raise HTTPException(404, "Incident not found")


def require_idle_pipeline(incident):
    if incident.pipeline_status in {"pending", "analysing"}:
        raise HTTPException(409, "AI processing in progress")
