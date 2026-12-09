import asyncio
from contextlib import asynccontextmanager
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch
from uuid import uuid4

import pytest
from app.services import restricted_ingestion as ingress


@asynccontextmanager
async def scope(value=None):
    yield value


def test_enabled_without_connection_denies():
    async def run():
        async with ingress.ingestion_write(object(), {}, 'ref'):
            pytest.fail('must not yield')
    with patch.object(ingress, 'get_settings', return_value=SimpleNamespace(restricted_ingestion=True)), patch.object(ingress, 'get_stores', return_value=SimpleNamespace(restricted_reads=None)):
        with pytest.raises(RuntimeError):
            asyncio.run(run())


def test_unverified_source_never_enters_restricted_scope():
    routing = SimpleNamespace(begin=lambda: scope(), execute=AsyncMock())
    async def run():
        async with ingress.ingestion_write(object(), {}, 'ref'):
            pytest.fail('must not yield')
    with patch.object(ingress, 'get_settings', return_value=SimpleNamespace(restricted_ingestion=True)), patch.object(ingress, 'get_stores', return_value=SimpleNamespace(restricted_reads=object())), patch.object(ingress, 'incident_session', lambda: scope(routing)), patch.object(ingress, 'resolve_pull_tenant', AsyncMock(return_value=None)), patch.object(ingress, 'tenant_transaction') as transaction:
        with pytest.raises(PermissionError):
            asyncio.run(run())
        transaction.assert_not_called()
        routing.execute.assert_not_awaited()


def test_verified_ingest_uses_scoped_transaction_and_global_id():
    tenant = uuid4()
    factory = object()
    routing = SimpleNamespace(begin=lambda: scope(), execute=AsyncMock(side_effect=[None, SimpleNamespace(scalar_one=lambda: 100123)]))
    session = SimpleNamespace(execute=AsyncMock(return_value=SimpleNamespace(scalar_one=lambda: True)), commit=AsyncMock())
    @asynccontextmanager
    async def transaction(f, t):
        assert (f, t) == (factory, tenant)
        yield session
    async def run():
        async with ingress.ingestion_write(SimpleNamespace(name='rapid7'), {}, 'ref') as result:
            assert result == (session, tenant, 'INC-100123', None)
    with patch.object(ingress, 'get_settings', return_value=SimpleNamespace(restricted_ingestion=True)), patch.object(ingress, 'get_stores', return_value=SimpleNamespace(restricted_reads=factory)), patch.object(ingress, 'incident_session', lambda: scope(routing)), patch.object(ingress, 'resolve_pull_tenant', AsyncMock(return_value=tenant)), patch.object(ingress, 'duplicate_or_raw', AsyncMock(return_value=None)), patch.object(ingress, 'tenant_transaction', transaction):
        asyncio.run(run())
    session.commit.assert_not_awaited()
    assert 'pg_advisory_xact_lock' in str(routing.execute.await_args_list[0].args[0])


def test_duplicate_does_not_open_payload_transaction():
    tenant = uuid4()
    routing = SimpleNamespace(begin=lambda: scope(), execute=AsyncMock())
    async def run():
        async with ingress.ingestion_write(SimpleNamespace(name='rapid7'), {}, 'ref') as result:
            assert result == (None, tenant, None, ('duplicate', 'INC-1'))
    with patch.object(ingress, 'get_settings', return_value=SimpleNamespace(restricted_ingestion=True)), patch.object(ingress, 'get_stores', return_value=SimpleNamespace(restricted_reads=object())), patch.object(ingress, 'incident_session', lambda: scope(routing)), patch.object(ingress, 'resolve_pull_tenant', AsyncMock(return_value=tenant)), patch.object(ingress, 'duplicate_or_raw', AsyncMock(return_value=('duplicate', 'INC-1'))), patch.object(ingress, 'tenant_transaction') as transaction:
        asyncio.run(run())
        transaction.assert_not_called()
