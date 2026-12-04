"""Live fan-out of incident and overview events (Redis pub/sub, or in-process when REDIS_URL is empty)."""
from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import AsyncIterator
from typing import Any

from app.core.config import get_settings

log = logging.getLogger(__name__)
CHANNEL = "microlenz:live"


class LiveBus:
    def __init__(self) -> None:
        self._redis = None
        self._local: set[asyncio.Queue] = set()
        url = get_settings().redis_url
        if url:
            import redis.asyncio as redis

            self._redis = redis.from_url(url, decode_responses=True)

    async def publish(self, kind: str, data: dict[str, Any]) -> None:
        msg = json.dumps({"kind": kind, "data": data}, default=str)
        if self._redis is not None:
            try:
                await self._redis.publish(CHANNEL, msg)
                return
            except Exception as exc:  # fall back to local delivery
                log.warning("Redis publish failed (%s); delivering locally", exc)
        for q in list(self._local):
            q.put_nowait(msg)

    async def subscribe(self) -> AsyncIterator[str]:
        if self._redis is not None:
            pubsub = self._redis.pubsub()
            await pubsub.subscribe(CHANNEL)
            try:
                async for m in pubsub.listen():
                    if m.get("type") == "message":
                        yield m["data"]
            finally:
                await pubsub.unsubscribe(CHANNEL)
                await pubsub.aclose()
        else:
            q: asyncio.Queue = asyncio.Queue(maxsize=1000)
            self._local.add(q)
            try:
                while True:
                    yield await q.get()
            finally:
                self._local.discard(q)

    async def cache_get(self, key: str) -> str | None:
        if self._redis is None:
            return None
        return await self._redis.get(key)

    async def cache_set(self, key: str, value: str, ttl: int = 30) -> None:
        if self._redis is not None:
            await self._redis.set(key, value, ex=ttl)

    async def close(self) -> None:
        if self._redis is not None:
            await self._redis.aclose()


_bus: LiveBus | None = None


def get_bus() -> LiveBus:
    global _bus
    if _bus is None:
        _bus = LiveBus()
    return _bus
