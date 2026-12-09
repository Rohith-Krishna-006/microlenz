"""Signed local JWT contract; does not broaden existing endpoint policies."""
from datetime import datetime, timedelta, timezone
import jwt
import pytest
from app.core import security
from app.core.config import Settings


@pytest.fixture
def settings(monkeypatch):
    cfg = Settings(auth_mode="local", jwt_secret="synthetic-test-secret-not-for-production", jwt_issuer="test-microlenz")
    monkeypatch.setattr(security, "get_settings", lambda: cfg)
    return cfg


def token(cfg, roles, **kwargs):
    claims = dict(sub="test-user", iss=cfg.jwt_issuer, exp=datetime.now(timezone.utc)+timedelta(minutes=5), roles=roles)
    claims.update(kwargs)
    return jwt.encode(claims, cfg.jwt_secret, algorithm="HS256")


@pytest.mark.parametrize("role,attribute", [("Analyst","role_analyst"),("SME","role_sme"),("SOC Lead","role_lead"),("Manager","role_manager"),("Admin","role_admin")])
def test_five_signed_roles(settings, role, attribute):
    assert security._decode(token(settings,[role]))["roles"] == [getattr(settings,attribute)]


def test_unknown_pipeline_and_internal_claims_do_not_grant_access(settings):
    assert security._decode(token(settings,["SOC.Pipeline","Pipeline","SOC.Admin","admin","unknown"]))["roles"] == []


def test_manager_and_admin_do_not_inherit_analyst_permissions(settings):
    roles=security._decode(token(settings,["Manager","Admin"]))["roles"]
    assert not set(roles).intersection(security.analyst_roles())


@pytest.mark.parametrize("claims", [{"iss":"wrong"},{"exp":datetime.now(timezone.utc)-timedelta(minutes=1)}])
def test_invalid_tokens_rejected(settings,claims):
    with pytest.raises(jwt.PyJWTError):
        security._decode(token(settings,["Admin"],**claims))


def test_non_list_roles_rejected(settings):
    with pytest.raises(jwt.PyJWTError):
        security._decode(token(settings,"Admin"))
