from types import SimpleNamespace
import pytest
from fastapi import HTTPException
from app.core.security import User
from app.services import access


@pytest.fixture(autouse=True)
def roles(monkeypatch):
    monkeypatch.setattr(access, 'get_settings', lambda: SimpleNamespace(
        role_analyst='SOC.Analyst', role_sme='SOC.SME', role_lead='SOC.Lead'))


def incident(owner='one', escalation=None, pipeline='analysed'):
    return SimpleNamespace(owner_oid=owner, escalation=escalation, pipeline_status=pipeline)


def user(oid='one', role='SOC.Analyst'):
    return User(oid=oid, name='Same display name', roles={role})


def test_owner_allowed():
    assert access.can_access(incident(), user())


def test_other_owner_denied():
    assert not access.can_access(incident(), user('two'))
    with pytest.raises(HTTPException) as exc:
        access.require_access(incident(), user('two'))
    assert exc.value.status_code == 404


def test_unassigned_and_blank_identity_denied():
    assert not access.can_access(incident(None), user())
    assert not access.can_access(incident(''), user(''))


def test_escalation_requires_exact_oid_and_role():
    row = incident(escalation={'to_oid': 'two', 'to_role': 'SME'})
    assert access.can_access(row, user('two', 'SOC.SME'))
    assert not access.can_access(row, user('two'))
    assert not access.can_access(row, user('three', 'SOC.SME'))


def test_non_soc_role_denied_even_if_owner():
    assert not access.can_access(incident(), user(role='SOC.Pipeline'))


@pytest.mark.parametrize('state', ['pending', 'analysing'])
def test_processing_cannot_be_resolved(state):
    with pytest.raises(HTTPException) as exc:
        access.require_idle_pipeline(incident(pipeline=state))
    assert exc.value.status_code == 409


def test_finished_pipeline_allowed():
    access.require_idle_pipeline(incident())
