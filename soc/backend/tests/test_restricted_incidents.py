import asyncio
from contextlib import asynccontextmanager
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch
from uuid import uuid4

import pytest
from sqlalchemy import select
from app.db.models import Incident
from app.services.restricted_incidents import member_incidents


def test_each_tenant_is_scoped_and_only_authorized_rows_are_projected():
    a, b = uuid4(), uuid4()
    user = SimpleNamespace(oid='actor')
    seen = []
    @asynccontextmanager
    async def scope(factory, tenant, oid):
        assert oid == user.oid
        own = SimpleNamespace(tenant_id=tenant, allowed=True, id=str(tenant))
        denied = SimpleNamespace(tenant_id=tenant, allowed=False)
        wrong = SimpleNamespace(tenant_id=uuid4(), allowed=True)
        async def execute(query):
            assert tenant in query.compile().params.values()
            return SimpleNamespace(scalars=lambda: SimpleNamespace(all=lambda: [own, denied, wrong]))
        yield SimpleNamespace(execute=execute, tenant=tenant)
    async def project(session, row):
        assert session.tenant == row.tenant_id
        seen.append(row.id)
        return row.id
    with patch('app.services.restricted_incidents.member_tenant_ids', AsyncMock(return_value=[a,b])), \
         patch('app.services.restricted_incidents.member_transaction', scope), \
         patch('app.services.restricted_incidents.can_access', side_effect=lambda r,u:r.allowed):
        assert asyncio.run(member_incidents(object(), user, select(Incident), project=project)) == [str(a),str(b)]
    assert seen == [str(a),str(b)]


def test_no_memberships_returns_no_rows():
    with patch('app.services.restricted_incidents.member_tenant_ids', AsyncMock(return_value=[])), \
         patch('app.services.restricted_incidents.member_transaction') as scope:
        assert asyncio.run(member_incidents(object(), SimpleNamespace(oid='actor'), select(Incident))) == []
        scope.assert_not_called()


def test_revoked_membership_does_not_fall_back():
    @asynccontextmanager
    async def denied(*args):
        raise PermissionError('revoked')
        yield
    with patch('app.services.restricted_incidents.member_tenant_ids', AsyncMock(return_value=[uuid4()])), \
         patch('app.services.restricted_incidents.member_transaction', denied):
        with pytest.raises(PermissionError):
            asyncio.run(member_incidents(object(), SimpleNamespace(oid='actor'), select(Incident)))
