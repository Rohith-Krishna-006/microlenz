import asyncio
from unittest.mock import AsyncMock, Mock

import pytest
from fastapi import HTTPException
from app.services.tenant_access import is_member, require_member, shared_membership


def session(value):
    result = Mock()
    result.scalar_one.return_value = value
    s = Mock()
    s.execute = AsyncMock(return_value=result)
    return s


@pytest.mark.parametrize('allowed', [True, False])
def test_membership_result(allowed):
    s = session(allowed)
    assert asyncio.run(is_member(s, 'INC-1', 'oid-1')) is allowed
    sql, params = s.execute.call_args.args
    assert params == {'incident_id': 'INC-1', 'oid': 'oid-1'}
    assert 't.id = i.tenant_id AND t.active' in str(sql)
    assert 'm.tenant_id = t.id AND m.active' in str(sql)


def test_no_identity_denied():
    s = session(True)
    assert not asyncio.run(is_member(s, 'INC-1', ''))
    s.execute.assert_not_called()


def test_no_membership_returns_404():
    with pytest.raises(HTTPException) as exc:
        asyncio.run(require_member(session(False), 'INC-1', 'oid-1'))
    assert exc.value.status_code == 404


def test_shared_membership_is_required():
    s = session(False)
    assert not asyncio.run(shared_membership(s, 'a', 'b'))
    assert s.execute.call_args.args[1] == {'actor': 'a', 'target': 'b'}


def test_database_failure_is_not_authorization():
    s = session(True)
    s.execute.side_effect = RuntimeError('database unavailable')
    with pytest.raises(RuntimeError):
        asyncio.run(is_member(s, 'INC-1', 'oid-1'))
