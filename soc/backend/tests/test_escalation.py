"""Escalation goes to a named SME or lead (routed by e-mail) and shows up on that person's page only."""
import httpx
import pytest

from app.core.config import get_settings
from app.main import app
from app.pipeline import orchestrator


@pytest.fixture
async def incident_id(stores, samples, verified_source, verified_record):
    from sqlalchemy import delete
    from app.db.base import incident_session
    from app.db.models import AssignmentCursor
    from uuid import uuid4
    async with incident_session() as s:
        await s.execute(delete(AssignmentCursor))
        await s.commit()
    rec = dict(next(r for r in samples if r.get("source_ref") == "TEST-PII-1"), source_ref=f"TEST-ESC-{uuid4().hex}")
    out = await orchestrator.process_record(verified_record(rec), verified_source)
    assert out.status == "created" and out.detail == "queued", out.detail
    return out.incident_id


@pytest.fixture
async def api():
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/v1") as c:
        yield c


def _as(monkeypatch, name, email, roles):
    s = get_settings()
    for k, v in dict(dev_user_name=name, dev_user_email=email, dev_user_oid=f"oid-{name}", dev_user_roles=roles).items():
        monkeypatch.setattr(s, k, v)


async def test_directory(api):
    d = (await api.get("/directory")).json()
    assert {"analysts", "sme", "lead"} <= d.keys()
    assert all("@" in p["email"] for p in d["sme"] + d["lead"])


async def test_escalate_to_named_sme_routes_to_their_page(api, incident_id, monkeypatch):
    r = await api.post(f"/incidents/{incident_id}/escalate", json={
        "to_role": "SME", "to_email": "kavya.menon@microlenz.example", "urgency": "High", "reason": "Need expert review"})
    assert r.status_code == 204, r.text
    inc = (await api.get(f"/incidents/{incident_id}")).json()
    assert inc["esc"] == "Kavya Menon (SME)" and inc["ex"]["to_email"] == "kavya.menon@microlenz.example"

    _as(monkeypatch, "Kavya Menon", "kavya.menon@microlenz.example", ["SOC.SME"])
    assert incident_id in [i["id"] for i in (await api.get("/sme/escalations")).json()]
    _as(monkeypatch, "Dr. R. Iyer", "r.iyer@microlenz.example", ["SOC.SME"])
    assert incident_id not in [i["id"] for i in (await api.get("/sme/escalations")).json()]
    _as(monkeypatch, "Anika", "anika@microlenz.example", ["SOC.Analyst"])
    assert (await api.get("/sme/escalations")).status_code == 403


async def test_escalate_to_lead_and_unknown_person(api, incident_id, monkeypatch):
    path = f"/incidents/{incident_id}/escalate"
    lead = {"to_role": "Lead", "to_email": "vikram.rao@microlenz.example", "reason": "Client impact"}
    bad = await api.post(path, json={"to_role": "SME", "to_email": "nobody@evil.example", "reason": "x"})
    assert bad.status_code == 422, bad.text
    forbidden = await api.post(path, json=lead)
    assert forbidden.status_code == 403, forbidden.text
    first = await api.post(path, json={"to_role": "SME", "to_email": "kavya.menon@microlenz.example", "reason": "Technical review"})
    assert first.status_code == 204, first.text
    _as(monkeypatch, "Kavya Menon", "kavya.menon@microlenz.example", ["SOC.SME"])
    ok = await api.post(path, json=lead)
    assert ok.status_code == 204, ok.text
    _as(monkeypatch, "Vikram Rao", "vikram.rao@microlenz.example", ["SOC.Lead"])
    assert incident_id in [i["id"] for i in (await api.get("/sme/escalations")).json()]
