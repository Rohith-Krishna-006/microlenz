"""End to end over all replay samples: nothing personal ever reaches the LLM, and counts come out right."""
import pytest

from app.pipeline import orchestrator
from app.pipeline.llm import client as llm_client


class SpyClient(llm_client.MockClient):
    prompts: list[str] = []

    async def chat_json(self, system, user):
        SpyClient.prompts.append(system + "\n" + user)
        return await super().chat_json(system, user)


@pytest.fixture(scope="module")
async def outcomes(stores, samples, verified_source, verified_record):
    mp = pytest.MonkeyPatch()
    spy = lambda model=None: SpyClient(model)  # noqa: E731
    mp.setattr(orchestrator, "get_client", spy)
    from app.services import overview
    mp.setattr(overview, "get_client", spy)
    from sqlalchemy import delete
    from app.db.base import incident_session
    from app.db.models import AssignmentCursor
    from app.pipeline.redis_worker import run_job
    try:
        SpyClient.prompts.clear()
        async with incident_session() as s:
            await s.execute(delete(AssignmentCursor))
            await s.commit()
        res = [await orchestrator.process_record(verified_record(r), verified_source) for r in samples]
        # Execute the actual claim/analysis path synchronously in the test only.
        states = {}
        for o in res:
            if o.status == "created" and o.detail == "queued":
                states[o.incident_id] = await run_job(o.incident_id)
        await overview.compute_snapshot()
        yield res, states
    finally:
        mp.undo()



async def _vault_values(incident_ids):
    from sqlalchemy import select
    from app.db.base import raw_session
    from app.db.models import VaultEntry
    from app.privacy.crypto import decrypt
    async with raw_session() as rs:
        rows = (await rs.execute(select(VaultEntry).where(VaultEntry.incident_id.in_(incident_ids)))).scalars().all()
    return [decrypt(r.value_encrypted) for r in rows]


async def test_all_samples_processed(outcomes, samples):
    rows, states = outcomes
    assert len(rows) == len(samples)
    assert all(o.status == "created" for o in rows), [o.detail for o in rows if o.status != "created"]
    assert all(o.detail == "queued" for o in rows), [o.detail for o in rows if o.detail != "queued"]
    assert len(states) == len(rows)
    assert set(states.values()) <= {"analysed", "ml_only", "review"}, states
    # Current policy preserves non-SOC source records for manual review.
    non_soc = next(o for o, r in zip(rows, samples) if r.get("source_ref") == "TEST-NONSOC-1")
    assert states[non_soc.incident_id] == "review"
    assert "analysed" in states.values(), "No incident completed AI analysis"


async def test_no_personal_value_in_any_prompt(outcomes):
    rows, _ = outcomes
    values = [v for v in await _vault_values([o.incident_id for o in rows if o.incident_id]) if len(v) >= 4]
    assert values, "vault should hold the masked values"
    assert SpyClient.prompts, "the LLM should have been called"
    for p in SpyClient.prompts:
        low = p.lower()
        leaked = [v for v in values if v.lower() in low]
        assert not leaked, "Personal values reached the mock LLM prompt"


async def test_overview_counts(outcomes):
    from app.services.overview import latest_snapshot
    rows, _ = outcomes
    snap = await latest_snapshot()
    assert snap.received >= len(rows)
    assert snap.pending == snap.received
    assert snap.new_incidents >= 1
    assert len(snap.lines) == 4


async def test_new_type_gets_draft_playbook(outcomes, tenant_id):
    from sqlalchemy import select
    from app.db.base import incident_session
    from app.db.models import Incident, Playbook
    rows, _ = outcomes
    ids = [o.incident_id for o in rows]
    async with incident_session() as s:
        inc = (await s.execute(select(Incident).where(Incident.id.in_(ids), Incident.is_new_type.is_(True)))).scalars().all()
        drafts = (await s.execute(select(Playbook).where(Playbook.status == "draft", Playbook.tenant_id == tenant_id, Playbook.origin == "tenant_v1"))).scalars().all()
    assert inc and drafts
    assert all(i.playbook_id in {d.id for d in drafts} for i in inc)


async def test_pipeline_round_robin(outcomes, tenant_id):
    """All accepted source records get an owner before analysis; AI does not auto-close."""
    from sqlalchemy import select
    from app.db.base import incident_session
    from app.db.models import Incident
    from app.services.assignment import load_roster
    roster = [a.name for a in load_roster()]
    outcomes_list, _ = outcomes
    ids = [o.incident_id for o in outcomes_list]
    async with incident_session() as s:
        rows = {r.id: r for r in (await s.execute(select(Incident).where(Incident.id.in_(ids)))).scalars()}
    assert len(rows) == len(ids) and roster
    assert [rows[i].owner_name for i in ids] == [roster[i % len(roster)] for i in range(len(ids))]
    assert all(r.tenant_id == tenant_id and not r.auto_closed and r.final_verdict is None for r in rows.values())
