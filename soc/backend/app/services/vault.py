"""PII vault: token <-> value per incident, encrypted, stored in the restricted raw store."""
from __future__ import annotations

from sqlalchemy import select

from app.db.base import raw_session
from app.db.models import VaultEntry
from app.privacy.crypto import decrypt, encrypt
from app.privacy.tokenizer import strip_hint


async def save(incident_id: str, vault: dict[str, tuple[str, str, str | None]]) -> None:
    async with raw_session() as s:
        for token, (kind, value, hint) in vault.items():
            s.add(VaultEntry(incident_id=incident_id, token=strip_hint(token), kind=kind, hint=hint,
                             value_encrypted=encrypt(value)))
        await s.commit()


async def load(incident_ids: list[str]) -> dict[str, dict[str, str]]:
    """{incident_id: {"[USER_1]": "j.mehta", ...}} - for authorised analyst views only."""
    if not incident_ids:
        return {}
    out: dict[str, dict[str, str]] = {i: {} for i in incident_ids}
    async with raw_session() as s:
        rows = (await s.execute(select(VaultEntry).where(VaultEntry.incident_id.in_(incident_ids)))).scalars()
        for r in rows:
            out[r.incident_id][r.token] = decrypt(r.value_encrypted)
    return out


async def entries(incident_id: str) -> list[VaultEntry]:
    async with raw_session() as s:
        return list((await s.execute(select(VaultEntry).where(VaultEntry.incident_id == incident_id))).scalars())
