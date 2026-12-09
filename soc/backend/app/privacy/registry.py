"""Client registry: who our clients are, so their names, domains and tenant ids are always masked."""
from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from app.core.config import get_settings


@dataclass
class Client:
    name: str
    aliases: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    tenant_ids: list[str] = field(default_factory=list)


class ClientRegistry:
    def __init__(self, clients: list[Client]) -> None:
        self.clients = clients

    @classmethod
    def load(cls, path: Path) -> "ClientRegistry":
        if not path.exists():
            return cls([])
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        return cls([Client(name=c["name"], aliases=c.get("aliases", []), domains=c.get("domains", []),
                           tenant_ids=[t.lower() for t in c.get("tenant_ids", [])]) for c in data.get("clients", [])])

    def all_names(self) -> list[str]:
        return [n for c in self.clients for n in [c.name, *c.aliases]]

    def all_domains(self) -> list[str]:
        return [d for c in self.clients for d in c.domains]

    def identify(self, record: dict[str, Any]) -> Client | None:
        """Find the client of an incident from tenant id, explicit client name or an e-mail/url domain."""
        tenant = str(record.get("tenant_id") or "").lower()
        explicit = str(record.get("client") or record.get("client_name") or "").lower()
        text = " ".join(str(v) for v in record.values() if isinstance(v, str)).lower()
        for c in self.clients:
            if tenant and tenant in c.tenant_ids:
                return c
            if explicit and explicit in {c.name.lower(), *[a.lower() for a in c.aliases]}:
                return c
        for c in self.clients:
            if any(d.lower() in text for d in c.domains):
                return c
        return None


@lru_cache
def get_registry() -> ClientRegistry:
    settings = get_settings()
    registry = ClientRegistry.load(settings.client_registry_file)
    if settings.environment == "production" and (not registry.clients or any(not c.name.strip() for c in registry.clients)):
        raise RuntimeError("Client privacy registry is missing, empty or invalid")
    return registry
