"""Public signup and unavailable-storage behavior, no database or external identity calls."""
import asyncio
import pytest
from fastapi import HTTPException
from app import auth


@pytest.fixture(autouse=True)
def synthetic_settings(monkeypatch):
    cfg=auth.Settings(_env_file=None, database_url=None, dev_auth_bypass=False,
                      signup_roles=["Analyst","Admin","SME","SOC Lead","Manager"])
    monkeypatch.setattr(auth,"get_settings",lambda:cfg)


def registration(role):
    return auth.RegisterIn(first_name="Synthetic", last_name="User",email="test@example.invalid",
                           role=role,password="Synthetic123!",confirm_password="Synthetic123!")


def test_public_role_list_excludes_privilege():
    assert asyncio.run(auth.roles()) == ["Analyst"]


@pytest.mark.parametrize("role",["Admin","SME","SOC Lead","Manager"])
def test_privileged_self_registration_is_rejected(role):
    with pytest.raises(HTTPException) as exc:
        asyncio.run(auth.register(registration(role),None))
    assert exc.value.status_code == 422


def test_signup_without_db_does_not_issue_demo_token():
    with pytest.raises(HTTPException) as exc:
        asyncio.run(auth.register(registration("Analyst"),None))
    assert exc.value.status_code == 503


def test_login_without_db_does_not_issue_demo_token():
    with pytest.raises(HTTPException) as exc:
        asyncio.run(auth.login(auth.LoginIn(email="test@example.invalid",password="Synthetic123!"),None))
    assert exc.value.status_code == 503
