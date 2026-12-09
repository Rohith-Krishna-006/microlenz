import asyncio
from contextlib import asynccontextmanager
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import uuid4

import pytest
from fastapi import HTTPException
from app.db.models import Incident
from app.services import restricted_writes as writes


def test_disabled_uses_atomic_legacy_audit_and_commit():
    session = SimpleNamespace(execute=AsyncMock(), commit=AsyncMock())
    @asynccontextmanager
    async def legacy():
        yield session
    async def run():
        async with writes.workflow_write(SimpleNamespace(oid='u', name='User'), Incident, 'I-1', 'Incidents', 'Note') as s:
            assert s is session
            session.commit.assert_not_awaited()
        session.execute.assert_awaited_once()
        session.commit.assert_awaited_once()
    with patch.object(writes, 'write_factory', return_value=None), patch.object(writes, 'incident_session', legacy):
        asyncio.run(run())


def test_scoped_mutation_audits_inside_transaction_without_explicit_commit():
    tenant = uuid4()
    session = SimpleNamespace(execute=AsyncMock(side_effect=[SimpleNamespace(scalar_one_or_none=lambda: 'I-1'), None]), commit=AsyncMock())
    ended = []
    @asynccontextmanager
    async def member(factory, t, actor):
        assert (t, actor) == (tenant, 'u')
        yield session
        assert session.execute.await_count == 2
        ended.append(True)
    async def run():
        async with writes.workflow_write(SimpleNamespace(oid='u', name='User'), Incident, 'I-1', 'Incidents', 'Note') as s:
            assert s is session
    with patch.object(writes, 'write_factory', return_value=object()), patch.object(writes, 'member_tenant_ids', AsyncMock(return_value=[tenant])), patch.object(writes, 'member_transaction', member), patch.object(writes, 'incident_session') as legacy:
        asyncio.run(run())
        legacy.assert_not_called()
    assert ended == [True]
    session.commit.assert_not_awaited()


def test_no_memberships_denies_without_fallback():
    async def run():
        async with writes.workflow_write(SimpleNamespace(oid='u', name='User'), Incident, 'I-1', 'Incidents', 'Note'):
            pytest.fail('must not yield')
    with patch.object(writes, 'write_factory', return_value=object()), patch.object(writes, 'member_tenant_ids', AsyncMock(return_value=[])), patch.object(writes, 'incident_session') as legacy:
        with pytest.raises(HTTPException) as e:
            asyncio.run(run())
        assert e.value.status_code == 404
        legacy.assert_not_called()


def test_error_does_not_audit_or_commit():
    session = SimpleNamespace(execute=AsyncMock(), commit=AsyncMock())
    @asynccontextmanager
    async def legacy():
        yield session
    async def run():
        async with writes.workflow_write(SimpleNamespace(oid='u', name='User'), Incident, 'I-1', 'Incidents', 'Note'):
            raise ValueError('denied')
    with patch.object(writes, 'write_factory', return_value=None), patch.object(writes, 'incident_session', legacy):
        with pytest.raises(ValueError):
            asyncio.run(run())
    session.execute.assert_not_awaited()
    session.commit.assert_not_awaited()


def test_enabled_without_connection_fails_closed():
    with patch.object(writes, 'get_settings', return_value=SimpleNamespace(restricted_workflow_writes=True)), patch.object(writes, 'get_stores', return_value=SimpleNamespace(restricted_reads=None)):
        with pytest.raises(RuntimeError):
            writes.write_factory()


def test_worker_missing_provenance_denies():
    @asynccontextmanager
    async def legacy():
        yield object()
    async def run():
        async with writes.worker_write('I-1'):
            pytest.fail('must not yield')
    with patch.object(writes, 'write_factory', return_value=object()), patch.object(writes, 'incident_session', legacy), patch.object(writes, 'active_tenant_for_incident', AsyncMock(return_value=None)), patch.object(writes, 'incident_transaction') as scope:
        with pytest.raises(PermissionError):
            asyncio.run(run())
        scope.assert_not_called()
