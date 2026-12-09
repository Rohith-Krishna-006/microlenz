import asyncio
from contextlib import asynccontextmanager
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

from app.pipeline import redis_worker as worker


def test_unknown_tenant_is_not_processed(monkeypatch):
    @asynccontextmanager
    async def lookup():
        yield object()
    monkeypatch.setattr(worker, 'write_factory', lambda: object())
    monkeypatch.setattr(worker, 'incident_session', lookup)
    monkeypatch.setattr(worker, 'active_tenant_for_incident', AsyncMock(return_value=None))
    execute = AsyncMock()
    monkeypatch.setattr(worker, 'execute_claimed_incident', execute)
    assert asyncio.run(worker.run_job('INC-1')) == 'ineligible'
    execute.assert_not_awaited()


def test_claim_commits_before_analysis(monkeypatch):
    row = SimpleNamespace(pipeline_status='pending', masking_status='ok')
    tenant = uuid4()
    factory = object()
    commits = []
    session = SimpleNamespace(get=AsyncMock(return_value=row))
    @asynccontextmanager
    async def lookup():
        yield object()
    @asynccontextmanager
    async def transaction(f, t, incident_id):
        assert (f, t, incident_id) == (factory, tenant, 'INC-1')
        yield session
        commits.append(row.pipeline_status)
    async def analyse(incident_id):
        assert commits == ['analysing']
        row.pipeline_status = 'analysed'
    monkeypatch.setattr(worker, 'write_factory', lambda: factory)
    monkeypatch.setattr(worker, 'incident_session', lookup)
    monkeypatch.setattr(worker, 'active_tenant_for_incident', AsyncMock(return_value=tenant))
    monkeypatch.setattr(worker, 'incident_transaction', transaction)
    monkeypatch.setattr(worker, 'execute_claimed_incident', analyse)
    assert asyncio.run(worker.run_job('INC-1')) == 'analysed'
    assert commits == ['analysing', 'analysed']


def test_recovery_updates_only_scoped_incident_ids(monkeypatch):
    tenant = uuid4()
    factory = object()
    lookup_session = SimpleNamespace(scalars=AsyncMock(return_value=SimpleNamespace(all=lambda: ['INC-1', 'INC-2'])))
    scoped_session = SimpleNamespace(execute=AsyncMock())
    seen = []
    @asynccontextmanager
    async def lookup():
        yield lookup_session
    @asynccontextmanager
    async def transaction(f, t, incident_id):
        assert (f,t) == (factory, tenant)
        seen.append(incident_id)
        yield scoped_session
    monkeypatch.setattr(worker, 'write_factory', lambda: factory)
    monkeypatch.setattr(worker, 'incident_session', lookup)
    monkeypatch.setattr(worker, 'active_tenant_for_incident', AsyncMock(return_value=tenant))
    monkeypatch.setattr(worker, 'incident_transaction', transaction)
    asyncio.run(worker.recover_interrupted())
    assert seen == ['INC-1','INC-2']
    assert scoped_session.execute.await_count == 2
    for call, incident_id in zip(scoped_session.execute.await_args_list, seen):
        assert incident_id in call.args[0].compile().params.values()
