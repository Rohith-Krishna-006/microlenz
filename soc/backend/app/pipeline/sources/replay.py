"""Replay source: reads JSON files from a folder (one incident or a list per file).

Used until the Rapid7 connection details are available, and for tests. Drop files into data/replay/;
processed files move to data/replay/processed/.
"""
from __future__ import annotations

import json
import logging
import shutil
from pathlib import Path
from typing import Any

from app.pipeline.sources.base import IncidentSource

log = logging.getLogger(__name__)


class ReplaySource(IncidentSource):
    name = "replay"

    def __init__(self, folder: Path) -> None:
        self.folder = folder
        self.done = folder / "processed"

    async def fetch_new(self) -> list[dict[str, Any]]:
        self.folder.mkdir(parents=True, exist_ok=True)
        self.done.mkdir(exist_ok=True)
        records: list[dict[str, Any]] = []
        for path in sorted(self.folder.glob("*.json")):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                records.extend(data if isinstance(data, list) else [data])
                shutil.move(str(path), self.done / path.name)
            except Exception as exc:  # keep the file for inspection
                log.error("Replay file %s could not be read: %s", path.name, exc)
        return records

    def link_for(self, record: dict[str, Any]) -> str | None:
        return record.get("source_url") or record.get("link")
