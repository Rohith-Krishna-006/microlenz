"""Encryption for vault values / raw payloads, and keyed pseudonyms for the overview."""
from __future__ import annotations

import hashlib
import hmac
import logging
from functools import lru_cache

from cryptography.fernet import Fernet

from app.core.config import BASE_DIR, get_settings

log = logging.getLogger(__name__)
_DEV_KEY_FILE = BASE_DIR / "data" / ".vault_key"


@lru_cache
def _fernet() -> Fernet:
    s = get_settings()
    key = s.vault_key.strip()
    if not key:
        if s.environment == "production":
            raise RuntimeError("VAULT_KEY must be set in production")
        _DEV_KEY_FILE.parent.mkdir(parents=True, exist_ok=True)
        if _DEV_KEY_FILE.exists():
            key = _DEV_KEY_FILE.read_text().strip()
        else:
            key = Fernet.generate_key().decode()
            _DEV_KEY_FILE.write_text(key)
            log.warning("Generated a development vault key in %s. Set VAULT_KEY for real deployments.", _DEV_KEY_FILE)
    return Fernet(key.encode())


def encrypt(text: str) -> bytes:
    return _fernet().encrypt(text.encode("utf-8"))


def decrypt(blob: bytes) -> str:
    return _fernet().decrypt(blob).decode("utf-8")


@lru_cache
def _pseudonym_key() -> bytes:
    s = get_settings()
    if s.pseudonym_key:
        return s.pseudonym_key.encode()
    # Derive from the vault key so dev setups need one secret only.
    return hashlib.sha256(b"microlenz-pseudonym|" + _fernet()._signing_key).digest()  # noqa: SLF001


def pseudonym(value: str, prefix: str = "P") -> str:
    """Stable, non-reversible pseudonym (used for analysts / incidents in the overview)."""
    digest = hmac.new(_pseudonym_key(), value.encode("utf-8"), hashlib.sha256).hexdigest()[:12]
    return f"{prefix}-{digest}"
