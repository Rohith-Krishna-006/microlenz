import asyncio
from contextlib import asynccontextmanager
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from app.db.tenant_context import tenant_transaction


def factory(role=True, dialect='postgresql'):
    events = []
    session = SimpleNamespace()
    session.get_bind = lambda: SimpleNamespace(dialect=SimpleNamespace(name=dialect))
    session.execute = AsyncMock(return_value=SimpleNamespace(scalar_one=lambda: role))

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
    session.begin = begin

    @asynccontextmanager
    async def open_session():
        try:
            yield session
        finally:
            events.append('close')
    return open_session, session, events


def test_scope_sets_local_context():
    async def run():
        open_session, session, events = factory()
        tenant = uuid4()
        async with tenant_transaction(open_session, tenant) as scoped:
            assert scoped is session
            call = session.execute.await_args_list[1]
            assert 'true)' in str(call.args[0])
            assert call.args[1] == {'tenant': str(tenant)}
        assert events == ['begin', 'commit', 'close']
    asyncio.run(run())


@pytest.mark.parametrize('role,dialect', [(False,'postgresql'), (True,'sqlite')])
def test_rejects_incompatible_connection(role,dialect):
    async def run():
        open_session, session, events = factory(role,dialect)
        with pytest.raises(RuntimeError):
            async with tenant_transaction(open_session, uuid4()):
                pytest.fail('must not yield')
        assert events == ['begin', 'rollback', 'close']
    asyncio.run(run())


def test_rollback_on_error():
    async def run():
        open_session, _, events = factory()
        with pytest.raises(ValueError):
            async with tenant_transaction(open_session, uuid4()):
                raise ValueError('failure')
        assert events == ['begin', 'rollback', 'close']
    asyncio.run(run())


@pytest.mark.parametrize('tenant', [None, '', 'invalid', '00000000-0000-0000-0000-000000000000'])
def test_rejects_invalid_tenant(tenant):
    async def run():
        open_session, _, events = factory()
        with pytest.raises(ValueError):
            async with tenant_transaction(open_session, tenant):
                pytest.fail('must not yield')
        assert not events
    asyncio.run(run())
