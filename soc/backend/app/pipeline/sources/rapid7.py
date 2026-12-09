
"""MicrolenZ Rapid7 InsightIDR alert-level connector."""

from __future__ import annotations

import logging
import asyncio
import re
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


    async def _get_json(
        self, client, endpoint, *, params=None,
        detail_api=False
    ):
        headers = {
            k: v for k, v in self.headers.items()
            if not detail_api
            or k.lower() != "accept-version"
        }

        for attempt in range(3):
            try:
                response = await client.get(
                    self.base + endpoint,
                    params=params,
                    headers=headers,
                    follow_redirects=False,
                )

                if response.status_code in (
                    429, 500, 502, 503, 504
                ) and attempt < 2:
                    delay = 2 ** attempt

                    try:
                        delay = max(
                            delay,
                            float(response.headers.get(
                                "Retry-After", 0
                            ))
                        )
                    except ValueError:
                        pass

                    if delay > 30:
                        response.raise_for_status()

                    await asyncio.sleep(delay)
                    continue

                response.raise_for_status()

                if len(response.content) > 2_000_000:
                    raise ValueError(
                        "Rapid7 response exceeds limit"
                    )

                body = response.json()

                if not isinstance(body, dict):
                    raise ValueError(
                        "Unexpected Rapid7 response"
                    )

                return body

            except httpx.TransportError:
                if attempt == 2:
                    raise
                await asyncio.sleep(2 ** attempt)

    @staticmethod
    def _apply_evidence(record, detail, actors):
        expected = str(
            record.get("tenant_id") or ""
        ).lower()

        actual = str(
            (detail.get("organization") or {})
            .get("id") or ""
        ).lower()

        if not expected or expected != actual:
            raise ValueError("Rapid7 tenant mismatch")

        result = dict(record)

        techniques = (
            (detail.get("rule") or {})
            .get("mitre_tcodes") or []
        )

        valid = sorted({
            item.upper()
            for item in techniques
            if isinstance(item, str)
            and re.fullmatch(
                r"T[0-9]{4}(?:[.][0-9]{3})?",
                item.upper()
            )
        })

        if valid:
            result["mitre_techniques"] = ", ".join(valid)

        priority = str(
            detail.get("priority") or ""
        ).lower()

        if priority in {
            "critical", "high", "medium",
            "low", "informational"
        }:
            result["severity"] = priority

        hosts = set()

        for field in (
            detail.get("rule_keys_of_interest") or []
        ):
            if not isinstance(field, dict):
                continue

            if field.get("key") != "hostname":
                continue

            values = field.get("values") or []

            if not isinstance(values, list):
                continue

            for value in values:
                if isinstance(value, str) and re.fullmatch(
                    r"[A-Za-z0-9][A-Za-z0-9._-]{0,252}",
                    value
                ):
                    hosts.add(value.lower())

        if len(hosts) == 1:
            result["affected_device"] = next(iter(hosts))

        # Deliberately outside canonical fields.
        # The existing ingestion pipeline encrypts
        # this evidence with the original raw record.
        result["rapid7_evidence"] = {
            "schema_version": 1,
            "rule_matching_keys":
                detail.get("rule_matching_keys") or [],
            "rule_keys_of_interest":
                detail.get("rule_keys_of_interest") or [],
            "log_details":
                detail.get("log_details") or [],
            "prediction_data":
                detail.get("prediction_data") or {},
            "prediction_metadata":
                detail.get("prediction_metadata") or {},
            "triggering_event_type":
                detail.get("triggering_event_type"),
            "disposition":
                detail.get("disposition"),
            "actors": actors,
            "mitre_tcodes": valid,
        }

        return result

    async def _enrich_alert(self, client, record):
        identifier = quote(
            str(record["source_ref"]), safe=""
        )

        endpoint = "/idr/at/alerts/" + identifier

        detail = await self._get_json(
            client, endpoint, detail_api=True
        )

        expected = str(
            record.get("tenant_id") or ""
        ).lower()

        actual = str(
            (detail.get("organization") or {})
            .get("id") or ""
        ).lower()

        if (
            not expected
            or expected != actual
            or actual not in self.allowed_tenants
        ):
            raise ValueError("Rapid7 tenant mismatch")

        actors = []

        for index in range(20):
            body = await self._get_json(
                client,
                endpoint + "/actors",
                params={"index": index, "size": 100},
                detail_api=True
            )

            page = body.get("actors")

            if not isinstance(page, list):
                raise ValueError("Invalid actor response")

            actors.extend(page)

            metadata = body.get("metadata") or {}

            if metadata.get("is_last_index") is True:
                break

            if not page:
                break

        else:
            raise ValueError("Actor pagination limit")

        return self._apply_evidence(
            record, detail, actors
        )

    async def _existing_refs(self, records):
        from sqlalchemy import select
        from app.db.base import incident_session
        from app.db.models import RawIncident

        refs = [
            r["source_ref"] for r in records
            if r.get("source_ref")
        ]

        existing = set()

        async with incident_session() as session:
            for offset in range(0, len(refs), 500):
                result = await session.execute(
                    select(RawIncident.source_ref).where(
                        RawIncident.source == self.name,
                        RawIncident.source_ref.in_(
                            refs[offset:offset + 500]
                        )
                    )
                )
                existing.update(result.scalars().all())

        return existing

    async def _get_pages(
        self,
        client: httpx.AsyncClient,
        endpoint: str,
    ) -> list[dict[str, Any]]:

        records = []
        index = 0

        while True:
            if index >= 100:
                raise ValueError(
                    "Rapid7 pagination limit reached"
                )

            body = await self._get_json(
                client, endpoint,
                params={"index": index, "size": 100}
            )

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

        existing = await self._existing_refs(records)
        enriched = []
        deferred = 0

        async with httpx.AsyncClient(
            timeout=30,
            follow_redirects=False,
        ) as client:
            for record in records:

                if record["source_ref"] in existing:
                    continue

                try:
                    enriched.append(
                        await self._enrich_alert(
                            client, record
                        )
                    )
                except Exception as exc:
                    deferred += 1
                    log.warning(
                        "Rapid7 evidence deferred (%s)",
                        type(exc).__name__
                    )

                    # Do not hammer the API after throttling or authorization failure.
                    # Leave this and subsequent alerts eligible for the next poll.
                    if isinstance(exc, httpx.HTTPStatusError) and exc.response.status_code in (401, 403, 429):
                        log.warning("Rapid7 evidence polling paused after authorization or rate limit response")
                        break

                    if isinstance(exc, (
                        httpx.HTTPStatusError,
                        httpx.TransportError
                    )):
                        fallback = dict(record)
                        fallback["rapid7_evidence"] = {
                            "schema_version": 1,
                            "status": "unavailable"
                        }
                        enriched.append(fallback)

        log.info(
            "Rapid7 evidence enriched=%d deferred=%d",
            len(enriched), deferred
        )

        records = enriched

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
