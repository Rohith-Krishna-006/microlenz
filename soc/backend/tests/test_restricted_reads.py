import asyncio
from contextlib import asynccontextmanager
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch
from uuid import uuid4

import pytest
from app.db.tenant_context import member_tenant_ids, member_transaction, incident_transaction
from app.services.tenant_knowledge import restricted_member_playbooks, restricted_incident_knowledge


def fake_session(*results):
    s = SimpleNamespace(get_bind=lambda: SimpleNamespace(dialect=SimpleNamespace(name='postgresql')))
    s.execute = AsyncMock(side_effect=results)
    events = []

    @asynccontextmanager
    async def begin():
        events.append('begin')
        try:
            yield
        except BaseException:
            events.append('rollback')
            raise
        else:
            events.append('commit')

    @asynccontextmanager
    async def factory():
        try:
            yield s
        finally:
            events.append('close')
    s.begin = begin
    return factory, s, events


def scalar(value):
    return SimpleNamespace(scalar_one=lambda: value)


def test_discovery_sets_actor_and_clears_tenant():
    tenant = uuid4()
    result = SimpleNamespace(scalars=lambda: SimpleNamespace(all=lambda: [tenant]))
    factory, s, events = fake_session(scalar(True), None, None, result)
    assert asyncio.run(member_tenant_ids(factory, 'actor')) == [tenant]
    calls = s.execute.await_args_list
    assert "microlenz.tenant_id', '', true" in str(calls[1].args[0])
    assert calls[2].args[1] == {'oid': 'actor'}
    assert calls[3].args[1] == {'oid': 'actor'}
    assert events == ['begin', 'commit', 'close']


@pytest.mark.parametrize('allowed', [True, False])
@pytest.mark.parametrize('kind', ['member', 'incident'])
def test_scope_rechecks_authorization(kind, allowed):
    tenant = uuid4()
    factory, s, events = fake_session(scalar(True), None, None, scalar(allowed))
    scope = member_transaction if kind == 'member' else incident_transaction

    async def run():
        async with scope(factory, tenant, 'identifier') as current:
            assert allowed
            assert current is s
    if allowed:
        asyncio.run(run())
    else:
        with pytest.raises(PermissionError):
            asyncio.run(run())
    assert s.execute.await_args_list[-1].args[1]['tenant'] == tenant
    assert events == ['begin', 'commit' if allowed else 'rollback', 'close']


def test_missing_actor_fails_before_opening_session():
    factory, s, events = fake_session()
    with pytest.raises(ValueError):
        asyncio.run(member_tenant_ids(factory, ''))
    assert not events


def test_playbooks_each_membership_has_separate_scope():
    a, b = uuid4(), uuid4()
    visited = []
    @asynccontextmanager
    async def scope(factory, tenant, oid):
        visited.append((tenant, oid))
        yield tenant
    with patch('app.db.tenant_context.member_tenant_ids', AsyncMock(return_value=[a, b])), \
         patch('app.db.tenant_context.member_transaction', scope), \
         patch('app.services.tenant_knowledge.member_playbooks', AsyncMock(side_effect=[[SimpleNamespace(id='b')], [SimpleNamespace(id='a')]])):
        rows = asyncio.run(restricted_member_playbooks(object(), 'actor', 'approved'))
    assert visited == [(a, 'actor'), (b, 'actor')]
    assert [r.id for r in rows] == ['a', 'b']


def test_worker_knowledge_uses_incident_scope():
    tenant = uuid4()
    factory = object()
    @asynccontextmanager
    async def scope(supplied, supplied_tenant, incident_id):
        assert (supplied, supplied_tenant, incident_id) == (factory, tenant, 'INC-X')
        yield 'session'
    with patch('app.db.tenant_context.incident_transaction', scope), \
         patch('app.services.tenant_knowledge.load_knowledge', AsyncMock(return_value=([], []))) as load:
        assert asyncio.run(restricted_incident_knowledge(factory, 'INC-X', tenant)) == ([], [])
        load.assert_awaited_once_with('session', tenant)
