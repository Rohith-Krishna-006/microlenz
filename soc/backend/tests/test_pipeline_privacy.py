"""End to end over all replay samples: nothing personal ever reaches the LLM, and counts come out right."""
import pytest

from app.pipeline import orchestrator
from app.pipeline.llm import client as llm_client
from app.pipeline.sources.base import IncidentSource


class _Src(IncidentSource):
    name = "replay"

    async def fetch_new(self):
        return []


class SpyClient(llm_client.MockClient):
    prompts: list[str] = []

    async def chat_json(self, system, user):
        SpyClient.prompts.append(system + "\n" + user)
        return await super().chat_json(system, user)


@pytest.fixture(scope="module")
async def outcomes(stores, samples):
    mp = pytest.MonkeyPatch()
    spy = lambda model=None: SpyClient(model)  # noqa: E731
    mp.setattr(orchestrator, "get_client", spy)
    from app.services import overview
    mp.setattr(overview, "get_client", spy)
    src = _Src()
    res = [await orchestrator.process_record(r, src) for r in samples]
    await overview.compute_snapshot()
    yield res
    mp.undo()


async def _vault_values():
    from sqlalchemy import select
    from app.db.base import raw_session
    from app.db.models import VaultEntry
    from app.privacy.crypto import decrypt
    async with raw_session() as rs:
        rows = (await rs.execute(select(VaultEntry))).scalars().all()
    return [decrypt(r.value_encrypted) for r in rows]


async def test_all_samples_processed(outcomes):
    status = [o.status for o in outcomes]
    assert status.count("error") == 0, [o.detail for o in outcomes if o.status == "error"]
    assert status.count("rejected") == 1  # TEST-NONSOC-1
    assert status.count("created") == len(outcomes) - 1


async def test_no_personal_value_in_any_prompt(outcomes):
    values = [v for v in await _vault_values() if len(v) >= 4]
    assert values, "vault should hold the masked values"
    assert SpyClient.prompts, "the LLM should have been called"
    for p in SpyClient.prompts:
        low = p.lower()
        leaked = [v for v in values if v.lower() in low]
        assert not leaked, f"personal values reached the LLM: {leaked[:3]}"


async def test_overview_counts(outcomes):
    from app.services.overview import latest_snapshot
    snap = await latest_snapshot()
    assert snap.received >= len(outcomes) - 1  # other tests may add incidents
    assert snap.pending == snap.received
    assert snap.new_incidents >= 1  # TEST-NEW-1 has no history
    assert len(snap.lines) == 4


async def test_new_type_gets_draft_playbook(outcomes):
    from sqlalchemy import select
    from app.db.base import incident_session
    from app.db.models import Incident, Playbook
    async with incident_session() as s:
        inc = (await s.execute(select(Incident).where(Incident.is_new_type.is_(True)))).scalars().all()
        drafts = (await s.execute(select(Playbook).where(Playbook.status == "draft"))).scalars().all()
    assert inc and drafts
    assert all(i.playbook_id in {d.id for d in drafts} for i in inc)


async def test_pipeline_round_robin(outcomes):
    """Every incident needing an analyst is assigned in rotation; auto-closed FPs are not assigned."""
    from sqlalchemy import select
    from app.db.base import incident_session
    from app.db.models import Incident
    from app.services.assignment import load_roster
    roster = [a.name for a in load_roster()]
    async with incident_session() as s:
        rows = (await s.execute(select(Incident).order_by(Incident.id))).scalars().all()
    open_ = [r for r in rows if not r.auto_closed]
    assert [r.owner_name for r in open_] == [roster[i % len(roster)] for i in range(len(open_))]
    assert all(r.owner_name is None for r in rows if r.auto_closed)
