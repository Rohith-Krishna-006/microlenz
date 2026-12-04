"""Live fan-out through a real Redis server (skipped when redis-server is not installed)."""
import asyncio
import json
import shutil
import socket
import subprocess
import time

import pytest

from app.core.config import get_settings
from app.services.live import LiveBus

pytestmark = pytest.mark.skipif(not shutil.which("redis-server"), reason="redis-server not installed")


@pytest.fixture(scope="module")
def redis_url():
    sock = socket.socket(); sock.bind(("127.0.0.1", 0)); port = sock.getsockname()[1]; sock.close()
    proc = subprocess.Popen(["redis-server", "--port", str(port), "--save", "", "--appendonly", "no"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(50):
        try:
            socket.create_connection(("127.0.0.1", port), 0.1).close(); break
        except OSError:
            time.sleep(0.1)
    yield f"redis://127.0.0.1:{port}/0"
    proc.terminate(); proc.wait()


async def _roundtrip(bus: LiveBus):
    got = []

    async def listen():
        async for msg in bus.subscribe():
            got.append(json.loads(msg)); return

    task = asyncio.create_task(listen())
    await asyncio.sleep(0.3)
    await bus.publish("incident.created", {"id": "INC-1"})
    await asyncio.wait_for(task, 5)
    return got


async def test_redis_pubsub(redis_url, monkeypatch):
    monkeypatch.setattr(get_settings(), "redis_url", redis_url)
    bus = LiveBus()
    assert bus._redis is not None
    got = await _roundtrip(bus)
    assert got == [{"kind": "incident.created", "data": {"id": "INC-1"}}]
    await bus.cache_set("k", "v"); assert await bus.cache_get("k") == "v"
    await bus.close()


async def test_local_fallback(monkeypatch):
    monkeypatch.setattr(get_settings(), "redis_url", "")
    got = await _roundtrip(LiveBus())
    assert got[0]["data"]["id"] == "INC-1"
