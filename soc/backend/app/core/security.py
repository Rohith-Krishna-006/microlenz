
"""MicrolenZ authentication and role-based access control.

AUTH_MODE=entra : Microsoft Entra ID authentication.
AUTH_MODE=local : MicrolenZ HS256 JWT authentication.
AUTH_MODE=dev   : Development authentication only.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from functools import lru_cache

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.core.config import get_settings

log = logging.getLogger(__name__)
_bearer = HTTPBearer(auto_error=False)


@dataclass
class User:
    oid: str
    name: str
    roles: set[str] = field(default_factory=set)
    email: str = ""

    def has(self, *roles: str) -> bool:
        return bool(self.roles & set(roles))


@lru_cache
def _jwks() -> jwt.PyJWKClient:
    tenant = get_settings().entra_tenant_id

    return jwt.PyJWKClient(
        f"https://login.microsoftonline.com/{tenant}/discovery/v2.0/keys",
        cache_keys=True,
    )


def _decode(token: str) -> dict:
    s = get_settings()

    # MicrolenZ local JWT authentication
    if s.auth_mode == "local":
        if not s.jwt_secret:
            raise jwt.InvalidTokenError(
                "JWT secret not configured"
            )

        claims = jwt.decode(
            token,
            s.jwt_secret,
            algorithms=["HS256"],
            issuer=s.jwt_issuer,
            options={
                "require": ["exp", "iss", "sub", "roles"]
            },
        )

        roles = claims["roles"]

        if not isinstance(roles, list):
            raise jwt.InvalidTokenError(
                "Invalid roles claim"
            )

        role_map = {
            "Analyst": s.role_analyst,
            "SME": s.role_sme,
            "SOC Lead": s.role_lead,
            "Manager": s.role_manager,
            "Admin": s.role_admin,
        }

        claims["roles"] = [
            role_map[role]
            for role in roles
            if isinstance(role, str) and role in role_map
        ]

        return claims

    # Microsoft Entra ID authentication
    key = _jwks().get_signing_key_from_jwt(token).key

    audiences = [
        a for a in (
            s.entra_audience,
            s.entra_client_id,
            f"api://{s.entra_client_id}"
            if s.entra_client_id else "",
        )
        if a
    ]

    return jwt.decode(
        token,
        key,
        algorithms=["RS256"],
        audience=audiences,
        issuer=[
            f"https://login.microsoftonline.com/{s.entra_tenant_id}/v2.0",
            f"https://sts.windows.net/{s.entra_tenant_id}/",
        ],
        options={
            "require": ["exp", "iat", "aud", "iss"]
        },
    )


async def current_user(
    creds: HTTPAuthorizationCredentials | None = Depends(_bearer),
) -> User:

    s = get_settings()

    # Development mode
    if s.auth_mode == "dev":
        if s.environment == "production":
            raise HTTPException(
                status.HTTP_500_INTERNAL_SERVER_ERROR,
                "Development authentication is disabled in production",
            )

        return User(
            oid=s.dev_user_oid,
            name=s.dev_user_name,
            roles=set(s.dev_user_roles),
            email=s.dev_user_email,
        )

    # Bearer token validation
    if creds is None or creds.scheme.lower() != "bearer":
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            "Missing bearer token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        claims = _decode(creds.credentials)

    except jwt.PyJWTError as exc:
        log.info("Rejected token: %s", exc)

        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            "Invalid token",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    oid = claims.get("oid") or claims.get("sub")
    roles = claims.get("roles", [])
    if not isinstance(oid, str) or not oid.strip() or not isinstance(roles, list) or any(not isinstance(r, str) for r in roles):
        raise HTTPException(401, "Invalid identity claims")
    return User(
        oid=oid,
        name=claims.get("name")
        or claims.get("preferred_username", ""),
        roles=set(claims.get("roles", [])),
        email=claims.get("preferred_username")
        or claims.get("upn")
        or claims.get("email")
        or "",
    )


def require_roles(*roles: str):
    """Caller must hold at least one required role."""

    async def checker(
        user: User = Depends(current_user),
    ) -> User:

        if not user.has(*roles):
            raise HTTPException(
                status.HTTP_403_FORBIDDEN,
                "Insufficient role",
            )

        return user

    return checker


def analyst_roles() -> tuple[str, ...]:
    s = get_settings()

    return (
        s.role_analyst,
        s.role_sme,
        s.role_lead,
    )


def require_analyst():
    return require_roles(*analyst_roles())


def require_sme():
    s = get_settings()
    return require_roles(s.role_sme, s.role_lead)


def require_pipeline():
    s = get_settings()
    return require_roles(s.role_service)
