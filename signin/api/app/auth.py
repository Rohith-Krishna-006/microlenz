# app/auth.py
# Stack: FastAPI, Pydantic v2, SQLAlchemy 2 (async) + Alembic, PostgreSQL, Microsoft Entra ID tokens.
# Two ways in, one set of role checks:
#   1) Microsoft (Entra ID) -> frontend sends the Entra access token
#   2) Email + password (sign-up / sign-in) -> this API issues its own signed token
# Every setting comes from environment variables (see .env.example).
import hashlib
import hmac
import os
import re
import uuid
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from typing import Annotated, AsyncIterator, Literal

import jwt
from fastapi import APIRouter, Depends, FastAPI, HTTPException, status
from fastapi.concurrency import run_in_threadpool
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jwt import PyJWKClient
from pydantic import BaseModel, ConfigDict, Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import DateTime, String, select
from sqlalchemy.dialects.postgresql import ARRAY, insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


# ───────── settings ─────────
class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # Microsoft Entra ID
    entra_tenant_id: str = ""
    entra_client_id: str = ""
    entra_audience: str | None = None          # defaults to api://<client id>

    # Database / API
    database_url: str | None = None  # Loaded from environment
    cors_origins: list[str] = []               # JSON list, e.g. ["https://app.example.com"]
    api_prefix: str = "/v1"

    # Email + password accounts
    jwt_secret: str = ""                       # long random string; required for password sign-in
    jwt_issuer: str = "microlenz"
    jwt_ttl_minutes: int = 60
    signup_roles: list[str] = ["Analyst"]      # roles a person may pick at sign-up (keep "Admin" out)
    password_min_length: int = 8
    password_require_upper: bool = True
    password_require_lower: bool = True
    password_require_digit: bool = True
    password_require_special: bool = True

    # Local dev only: skips Entra and the database. Never enable in production.
    dev_auth_bypass: bool = False
    dev_user_email: str = "dev@localhost"
    dev_user_name: str = "Dev User"
    dev_user_roles: list[str] = ["Admin"]

    @property
    def audience(self) -> str:
        return self.entra_audience or f"api://{self.entra_client_id}"

    @property
    def entra_issuer(self) -> str:
        return f"https://login.microsoftonline.com/{self.entra_tenant_id}/v2.0"


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]


# ───────── database (Alembic: point env.py at Base.metadata) ─────────
class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)   # Entra oid, or a generated id
    email: Mapped[str] = mapped_column(String(320), unique=True, index=True)
    name: Mapped[str] = mapped_column(String(256), default="")
    first_name: Mapped[str | None] = mapped_column(String(100), nullable=True)
    last_name: Mapped[str | None] = mapped_column(String(100), nullable=True)
    password_hash: Mapped[str | None] = mapped_column(String(256), nullable=True)  # empty for Microsoft users
    roles: Mapped[list[str]] = mapped_column(ARRAY(String), default=list)
    last_login: Mapped[datetime] = mapped_column(DateTime(timezone=True))


@lru_cache
def _sessionmaker() -> async_sessionmaker[AsyncSession]:
    engine = create_async_engine(get_settings().database_url or "", pool_pre_ping=True, pool_size=2, max_overflow=0, pool_timeout=30, pool_recycle=300)
    return async_sessionmaker(engine, expire_on_commit=False)


async def get_db() -> AsyncIterator[AsyncSession | None]:
    if not get_settings().database_url:          # dev mode without a database
        yield None
        return
    async with _sessionmaker()() as session:
        yield session


DB = Annotated[AsyncSession | None, Depends(get_db)]


# ───────── passwords (stdlib scrypt: no extra packages) ─────────
def hash_password(pw: str) -> str:
    salt = os.urandom(16)
    h = hashlib.scrypt(pw.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return f"{salt.hex()}${h.hex()}"


def verify_password(pw: str, stored: str) -> bool:
    salt_hex, h_hex = stored.split("$")
    h = hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt_hex), n=2**14, r=8, p=1, dklen=32)
    return hmac.compare_digest(h.hex(), h_hex)


class PasswordPolicy(BaseModel):
    min_length: int
    require_upper: bool
    require_lower: bool
    require_digit: bool
    require_special: bool


def current_policy() -> PasswordPolicy:
    s = get_settings()
    return PasswordPolicy(
        min_length=s.password_min_length, require_upper=s.password_require_upper,
        require_lower=s.password_require_lower, require_digit=s.password_require_digit,
        require_special=s.password_require_special,
    )


def password_ok(pw: str, p: PasswordPolicy) -> bool:
    return (
        len(pw) >= p.min_length
        and (not p.require_upper or bool(re.search(r"[A-Z]", pw)))
        and (not p.require_lower or bool(re.search(r"[a-z]", pw)))
        and (not p.require_digit or bool(re.search(r"\d", pw)))
        and (not p.require_special or bool(re.search(r"[^A-Za-z0-9]", pw)))
    )


# ───────── tokens: this API's own (password users) and Entra ID (Microsoft users) ─────────
class Principal(BaseModel):
    id: str
    email: str
    name: str
    roles: list[str]
    source: Literal["entra", "local", "dev"] = "entra"


_bearer = HTTPBearer(auto_error=False)


def _issue_token(user_id: str, email: str, name: str, roles: list[str]) -> str:
    s = get_settings()
    if not s.jwt_secret:
        raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, "Password sign-in isn't configured on the server.")
    exp = datetime.now(timezone.utc) + timedelta(minutes=s.jwt_ttl_minutes)
    claims = {"sub": user_id, "iss": s.jwt_issuer, "exp": exp, "email": email, "name": name, "roles": roles}
    return jwt.encode(claims, s.jwt_secret, algorithm="HS256")


@lru_cache
def _jwks() -> PyJWKClient:
    s = get_settings()
    return PyJWKClient(f"https://login.microsoftonline.com/{s.entra_tenant_id}/discovery/v2.0/keys")


def _decode_entra(token: str) -> dict:
    s = get_settings()
    key = _jwks().get_signing_key_from_jwt(token).key
    return jwt.decode(token, key, algorithms=["RS256"], audience=s.audience, issuer=s.entra_issuer,
                      options={"require": ["exp", "iss", "aud"]})


def _decode_any(token: str) -> tuple[dict, str]:
    s = get_settings()
    unverified = jwt.decode(token, options={"verify_signature": False})
    if unverified.get("iss") == s.jwt_issuer:
        claims = jwt.decode(token, s.jwt_secret, algorithms=["HS256"], issuer=s.jwt_issuer,
                            options={"require": ["exp", "iss"]})
        return claims, "local"
    return _decode_entra(token), "entra"


async def current_principal(
    creds: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
) -> Principal:
    cfg = get_settings()
    if cfg.dev_auth_bypass:
        return Principal(id="dev-user", email=cfg.dev_user_email, name=cfg.dev_user_name,
                         roles=cfg.dev_user_roles, source="dev")
    if creds is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Sign in to continue.", {"WWW-Authenticate": "Bearer"})
    try:
        claims, source = await run_in_threadpool(_decode_any, creds.credentials)
    except jwt.PyJWTError:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Your session is invalid or expired. Sign in again.",
                            {"WWW-Authenticate": "Bearer"})
    return Principal(
        id=claims.get("oid") or claims["sub"],
        email=claims.get("preferred_username") or claims.get("email") or "",
        name=claims.get("name", ""),
        roles=claims.get("roles", []),
        source=source,  # type: ignore[arg-type]
    )


def require_roles(*allowed: str):
    """Use on EVERY endpoint: Depends(require_roles()) = any signed-in user; pass names to restrict."""
    async def dep(p: Annotated[Principal, Depends(current_principal)]) -> Principal:
        if allowed and not set(allowed) & set(p.roles):
            raise HTTPException(status.HTTP_403_FORBIDDEN, "You don't have access to this resource.")
        return p
    return dep


# ───────── schemas ─────────
EMAIL_RE = r"^[^@\s]+@[^@\s]+\.[^@\s]+$"


class MeOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    email: str
    name: str
    roles: list[str]


class TokenOut(BaseModel):
    access_token: str
    user: MeOut


class LoginIn(BaseModel):
    email: str = Field(pattern=EMAIL_RE, max_length=320)
    password: str = Field(min_length=1, max_length=128)


class RegisterIn(BaseModel):
    first_name: str = Field(min_length=1, max_length=100)
    last_name: str = Field(min_length=1, max_length=100)
    email: str = Field(pattern=EMAIL_RE, max_length=320)
    role: str
    password: str = Field(max_length=128)
    confirm_password: str = Field(max_length=128)

    @model_validator(mode="after")
    def _match(self):
        if self.password != self.confirm_password:
            raise ValueError("Passwords do not match.")
        return self


# ───────── routes (mounted under /v1) ─────────
router = APIRouter(prefix="/auth", tags=["auth"])


@router.get("/policy", response_model=PasswordPolicy)
async def policy() -> PasswordPolicy:
    """Password rules, so the sign-up form always matches the server."""
    return current_policy()


@router.get("/roles", response_model=list[str])
async def roles() -> list[str]:
    """Roles a person can pick when signing up."""
    # Public signup cannot grant a privileged role, even if misconfigured.
    return [role for role in get_settings().signup_roles if role == "Analyst"]


@router.post("/register", response_model=TokenOut, status_code=status.HTTP_201_CREATED)
async def register(body: RegisterIn, db: DB) -> TokenOut:
    s = get_settings()
    if body.role != "Analyst" or body.role not in s.signup_roles:
        raise HTTPException(422, "Choose a valid role.")
    if not password_ok(body.password, current_policy()):
        raise HTTPException(422, "Your password doesn't meet all the rules.")
    email, name = body.email.lower(), f"{body.first_name.strip()} {body.last_name.strip()}"
    if db is None and not s.dev_auth_bypass:
        raise HTTPException(503, "Authentication storage is unavailable.")
    if s.dev_auth_bypass:
        return TokenOut(access_token="dev-token", user=MeOut(id="dev-user", email=email, name=name, roles=[body.role]))
    if (await db.execute(select(User.id).where(User.email == email))).first():
        raise HTTPException(409, "An account with this email already exists. Sign in instead.")
    user = User(
        id=uuid.uuid4().hex, email=email, name=name, first_name=body.first_name.strip(),
        last_name=body.last_name.strip(), password_hash=await run_in_threadpool(hash_password, body.password),
        roles=[body.role], last_login=datetime.now(timezone.utc),
    )
    db.add(user)
    await db.commit()
    return TokenOut(access_token=_issue_token(user.id, email, name, user.roles),
                    user=MeOut(id=user.id, email=email, name=name, roles=user.roles))


@router.post("/login", response_model=TokenOut)
async def login(body: LoginIn, db: DB) -> TokenOut:
    s = get_settings()
    if db is None and not s.dev_auth_bypass:
        raise HTTPException(503, "Authentication storage is unavailable.")
    if s.dev_auth_bypass:
        return TokenOut(access_token="dev-token", user=MeOut(
            id="dev-user", email=s.dev_user_email, name=s.dev_user_name, roles=s.dev_user_roles))
    user = (await db.execute(select(User).where(User.email == body.email.lower()))).scalar_one_or_none()
    ok = bool(user and user.password_hash and await run_in_threadpool(verify_password, body.password, user.password_hash))
    if not ok or user is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Email or password is incorrect.")
    user.last_login = datetime.now(timezone.utc)
    await db.commit()
    return TokenOut(access_token=_issue_token(user.id, user.email, user.name, user.roles),
                    user=MeOut(id=user.id, email=user.email, name=user.name, roles=user.roles))


@router.get("/me", response_model=MeOut)
async def me(p: Annotated[Principal, Depends(require_roles())], db: DB) -> MeOut:
    """Microsoft sign-in lands here: records the Entra user and returns their roles."""
    if p.source == "entra" and db is not None:
        now = datetime.now(timezone.utc)
        stmt = insert(User).values(id=p.id, email=p.email.lower(), name=p.name, roles=p.roles, last_login=now)
        stmt = stmt.on_conflict_do_update(
            index_elements=[User.id], set_={"email": p.email.lower(), "name": p.name, "roles": p.roles, "last_login": now})
        await db.execute(stmt)
        await db.commit()
    return MeOut(id=p.id, email=p.email, name=p.name, roles=p.roles)


# ───────── wiring ─────────
def create_app() -> FastAPI:
    s = get_settings()
    app = FastAPI(title="MicroLenz API", openapi_url=f"{s.api_prefix}/openapi.json", docs_url=f"{s.api_prefix}/docs")
    app.add_middleware(CORSMiddleware, allow_origins=s.cors_origins, allow_methods=["*"], allow_headers=["*"])
    app.include_router(router, prefix=s.api_prefix)   # in your real app: app.include_router(auth.router, prefix="/v1")
    return app


app = create_app()   # uvicorn app.auth:app --reload
