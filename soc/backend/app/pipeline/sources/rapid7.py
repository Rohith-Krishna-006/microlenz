
"""MicrolenZ Rapid7 InsightIDR alert-level connector."""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import quote

import httpx

from app.core.config import get_settings
from app.pipeline.sources.base import IncidentSource
from app.privacy.registry import get_registry

log = logging.getLogger(__name__)


class Rapid7Source(IncidentSource):
    name = "rapid7"

    def __init__(self) -> None:
        s = get_settings()

        if not (s.rapid7_region and s.rapid7_api_key):
            raise RuntimeError(
                "Rapid7 region or API key is missing"
            )

        self.base = (
            f"https://{s.rapid7_region}.api.insight.rapid7.com"
        )

        self.headers = {
            "X-Api-Key": s.rapid7_api_key,
            "Accept": "application/json",
            "Accept-version": "investigations-preview",
        }

        self.lookback = timedelta(
            minutes=s.rapid7_lookback_minutes
        )

        self.allowed_tenants = {
            tenant.lower()
            for client in get_registry().clients
            if client.name == "MicrolenZ Lab"
            for tenant in client.tenant_ids
        }

        if not self.allowed_tenants:
            raise RuntimeError(
                "Rapid7 lab tenant is not configured"
            )

    async def _get_pages(
        self,
        client: httpx.AsyncClient,
        endpoint: str,
    ) -> list[dict[str, Any]]:

        records = []
        index = 0

        while True:
            response = await client.get(
                f"{self.base}{endpoint}",
                params={
                    "index": index,
                    "size": 100,
                },
            )

            response.raise_for_status()
            body = response.json()

            records.extend(body.get("data", []))

            pages = int(
                body.get("metadata", {})
                .get("total_pages", 1) or 1
            )

            index += 1

            if index >= pages:
                break

        return records

    async def fetch_new(self) -> list[dict[str, Any]]:

        cutoff = datetime.now(timezone.utc) - self.lookback

        records = []
        seen = set()

        async with httpx.AsyncClient(
            timeout=30,
            headers=self.headers,
        ) as client:

            investigations = await self._get_pages(
                client,
                "/idr/v2/investigations",
            )

            log.info(
                "Rapid7 investigations retrieved: %d",
                len(investigations),
            )

            for inv in investigations:

                tenant = str(
                    inv.get("organization_id") or ""
                ).lower()

                if tenant not in self.allowed_tenants:
                    continue

                rrn = inv.get("rrn")

                if not rrn:
                    continue

                identifier = quote(str(rrn), safe="")

                alerts = await self._get_pages(
                    client,
                    f"/idr/v2/investigations/{identifier}/alerts",
                )

                for alert in alerts:

                    record = self._to_record(alert, inv)

                    ref = record.get("source_ref")

                    if not ref or ref in seen:
                        continue

                    try:
                        ts = datetime.fromisoformat(
                            str(record["timestamp"])
                            .replace("Z", "+00:00")
                        )

                        if ts.tzinfo is None:
                            ts = ts.replace(
                                tzinfo=timezone.utc
                            )

                    except (ValueError, TypeError):
                        log.warning(
                            "Skipping alert with invalid timestamp"
                        )
                        continue

                    if ts < cutoff:
                        continue

                    seen.add(ref)
                    records.append(record)

        log.info(
            "Rapid7 eligible unique alerts: %d",
            len(records),
        )

        return records

    @staticmethod
    def _to_record(
        alert: dict[str, Any],
        inv: dict[str, Any],
    ) -> dict[str, Any]:

        alert_id = alert.get("id") or alert.get("rrn")

        return {
            "source_ref": (
                str(alert_id) if alert_id else None
            ),

            "timestamp": (
                alert.get("created_time")
                or alert.get("first_event_time")
            ),

            "title": alert.get("title"),

            "description": (
                alert.get("alert_type_description")
                or alert.get("title")
                or ""
            ),

            "severity": (
                alert.get("severity")
                or inv.get("priority")
                or "Medium"
            ),

            "product": "RAPID7_INSIGHTIDR",

            "alert_category": (
                alert.get("alert_type")
                or alert.get("alert_source")
            ),

            "tenant_id": inv.get("organization_id"),

            "investigation_state": inv.get("status"),

            "source_url": inv.get("link"),

            "investigation_rrn": inv.get("rrn"),

            "detection_rule_rrn": alert.get(
                "detection_rule_rrn"
            ),

            "first_event_time": alert.get(
                "first_event_time"
            ),

            "latest_event_time": alert.get(
                "latest_event_time"
            ),
        }

    def link_for(
        self,
        record: dict[str, Any],
    ) -> str | None:

        return record.get("source_url")


def build_source():

    from app.pipeline.sources.replay import ReplaySource

    s = get_settings()

    if s.source == "rapid7":
        return Rapid7Source()

    return ReplaySource(s.replay_dir)
