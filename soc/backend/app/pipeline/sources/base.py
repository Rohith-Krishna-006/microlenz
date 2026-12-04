"""Incident sources. Each source yields raw records; the pipeline does the rest."""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any


class IncidentSource(ABC):
    name: str = "source"

    @abstractmethod
    async def fetch_new(self) -> list[dict[str, Any]]:
        """Return records not delivered before (the pipeline also de-duplicates by source_ref)."""

    def link_for(self, record: dict[str, Any]) -> str | None:
        """Deep link back to the record in the source system (shown as the SIEM source link)."""
        return None
