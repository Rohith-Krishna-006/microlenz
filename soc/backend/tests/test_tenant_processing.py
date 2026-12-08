import asyncio
from unittest.mock import AsyncMock, Mock
from uuid import uuid4

from app.services.tenant_access import resolve_pull_tenant, tenant_member_oids, active_tenant_for_incident
from app.pipeline.sources.rapid7 import Rapid7Source
from app.services import assignment


def session(value=None):
    result = Mock()
    result.scalar_one_or_none.return_value = value
    result.scalars.return_value.all.return_value = ['allowed']
    s = Mock()
    s.execute = AsyncMock(return_value=result)
    return s


def source():
    s = object.__new__(Rapid7Source)
    s.allowed_tenants = {'verified-org'}
    return s


def test_verified_pull_maps():
    tenant = uuid4()
    s = session(tenant)
    assert asyncio.run(resolve_pull_tenant(s, source(), {'tenant_id': 'VERIFIED-ORG'})) == tenant
    assert 'AND active' in str(s.execute.call_args.args[0])


def test_unknown_org_denied():
    s = session(uuid4())
    assert asyncio.run(resolve_pull_tenant(s, source(), {'tenant_id': 'other'})) is None
    s.execute.assert_not_called()


def test_push_cannot_spoof_pull():
    s = session(uuid4())
    push = Mock(name='push')
    push.name = 'rapid7'
    push.allowed_tenants = {'verified-org'}
    assert asyncio.run(resolve_pull_tenant(s, push, {'tenant_id': 'verified-org'})) is None
    s.execute.assert_not_called()


def test_inactive_tenant_denied():
    assert asyncio.run(resolve_pull_tenant(session(), source(), {'tenant_id': 'verified-org'})) is None


def test_unmapped_has_no_members():
    s = session()
    assert asyncio.run(tenant_member_oids(s, None)) == set()
    s.execute.assert_not_called()


def test_membership_scoped():
    s = session()
    tenant = uuid4()
    assert asyncio.run(tenant_member_oids(s, tenant)) == {'allowed'}
    assert s.execute.call_args.args[1] == {'tenant': tenant}
    assert 'm.active' in str(s.execute.call_args.args[0])


def test_unmapped_incident_denied():
    s = session()
    assert asyncio.run(active_tenant_for_incident(s, 'INC-X')) is None
    assert s.execute.call_args.args[1] == {'id': 'INC-X'}


def test_unmapped_assignment_denied(monkeypatch):
    monkeypatch.setattr(assignment, 'load_roster', lambda: [assignment.Analyst('A', 'allowed')])
    s = session()
    assert asyncio.run(assignment.next_analyst(s, None)) is None
    s.execute.assert_not_called()
