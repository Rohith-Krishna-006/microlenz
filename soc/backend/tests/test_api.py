"""API: versioned routes, role checks on every endpoint, Entra token validation."""
import time

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from app.core import security
from app.core.config import get_settings
from app.main import app

TENANT, CLIENT = "11111111-2222-3333-4444-555555555555", "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"


@pytest.fixture
async def api(stores):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/v1") as c:
        yield c


@pytest.fixture
def settings(monkeypatch):
    s = get_settings()
    yield lambda **kw: [monkeypatch.setattr(s, k, v) for k, v in kw.items()]


async def test_health_and_docs(api):
    assert (await api.get("/health")).status_code == 200
    assert (await api.get("/openapi.json")).status_code == 200


async def test_analyst_endpoints_in_dev_mode(api):
    r = await api.get("/analyst/workspace")
    assert r.status_code == 200 and "incidents" in r.json()
    assert (await api.get("/soc/overview")).status_code in (200, 404)


async def test_role_required(api, settings):
    settings(dev_user_roles=["Some.Other.Role"])
    for method, path in [("get", "/analyst/workspace"), ("get", "/soc/overview"), ("get", "/playbooks"),
                         ("post", "/pipeline/ingest"), ("post", "/playbooks/PB-X/approve")]:
        r = await getattr(api, method)(path, **({"json": {}} if method == "post" else {}))
        assert r.status_code == 403, (path, r.status_code)


async def test_analyst_cannot_approve_playbooks_or_ingest(api, settings):
    settings(dev_user_roles=["SOC.Analyst"])
    assert (await api.post("/playbooks/PB-X/approve")).status_code == 403
    assert (await api.post("/pipeline/ingest", json={"records": []})).status_code == 403


class _Key:
    def __init__(self, k): self.key = k


@pytest.fixture
def entra(settings, monkeypatch):
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    settings(auth_mode="entra", entra_tenant_id=TENANT, entra_client_id=CLIENT, entra_audience=f"api://{CLIENT}")
    monkeypatch.setattr(security, "_jwks", lambda: type("J", (), {"get_signing_key_from_jwt": lambda self, t: _Key(priv.public_key())})())

    def token(roles=("SOC.Analyst",), aud=f"api://{CLIENT}", iss=f"https://login.microsoftonline.com/{TENANT}/v2.0", exp=3600, key=priv):
        now = int(time.time())
        return jwt.encode({"oid": "u1", "name": "Analyst", "roles": list(roles), "aud": aud, "iss": iss,
                           "iat": now, "exp": now + exp}, key, algorithm="RS256", headers={"kid": "k1"})
    return token


async def test_entra_valid_token(api, entra):
    r = await api.get("/analyst/workspace", headers={"Authorization": f"Bearer {entra()}"})
    assert r.status_code == 200


@pytest.mark.parametrize("case", ["missing", "garbage", "wrong_aud", "wrong_iss", "expired", "wrong_key", "no_role"])
async def test_entra_rejections(api, entra, case):
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    tok = {"missing": None, "garbage": "abc.def.ghi", "wrong_aud": entra(aud="api://other"),
           "wrong_iss": entra(iss="https://evil.example/v2.0"), "expired": entra(exp=-60),
           "wrong_key": entra(key=other), "no_role": entra(roles=())}[case]
    r = await api.get("/analyst/workspace", headers={"Authorization": f"Bearer {tok}"} if tok else {})
    assert r.status_code == (403 if case == "no_role" else 401), case


async def test_dev_auth_refused_in_production(api, settings):
    settings(environment="production")
    assert (await api.get("/analyst/workspace")).status_code == 500
