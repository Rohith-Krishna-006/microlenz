"""Redis Streams transport for internal incident identifiers."""

from __future__ import annotations

import re
from dataclasses import dataclass

from redis.asyncio import Redis
from redis.exceptions import ResponseError


STREAM = "microlenz:analysis:stream"
GROUP = "microlenz-analysis-workers"
DLQ = "microlenz:analysis:dlq"

INCIDENT_ID = re.compile(r"INC-[0-9]+")
JOB_ID = re.compile(r"[0-9a-f]{32}")


@dataclass(frozen=True)
class StreamJob:
    message_id: str
    job_id: str
    incident_id: str


class StreamQueue:

    def __init__(
        self,
        url: str,
        stream: str = STREAM,
        group: str = GROUP,
    ):
        if not url:
            raise RuntimeError("Redis URL is required")

        self.redis = Redis.from_url(
            url,
            decode_responses=True,
            socket_connect_timeout=5,
            socket_timeout=10,
            health_check_interval=30,
        )

        self.stream = stream
        self.group = group

    async def initialize(self):
        await self.redis.ping()

        try:
            await self.redis.xgroup_create(
                self.stream,
                self.group,
                id="0-0",
                mkstream=True,
            )
        except ResponseError as exc:
            if "BUSYGROUP" not in str(exc):
                raise

    async def enqueue(
        self,
        job_id: str,
        incident_id: str,
    ) -> str:

        if not JOB_ID.fullmatch(job_id):
            raise ValueError("Invalid job identifier")

        if not INCIDENT_ID.fullmatch(incident_id):
            raise ValueError("Invalid incident identifier")

        return await self.redis.xadd(
            self.stream,
            {
                "job_id": job_id,
                "incident_id": incident_id,
            },
        )

    @staticmethod
    def decode(message_id, fields):
        if set(fields) != {"job_id", "incident_id"}:
            raise ValueError("Unexpected queue fields")

        if not JOB_ID.fullmatch(fields["job_id"]):
            raise ValueError("Invalid queued job identifier")

        if not INCIDENT_ID.fullmatch(fields["incident_id"]):
            raise ValueError("Invalid queued incident identifier")

        return StreamJob(
            message_id=message_id,
            job_id=fields["job_id"],
            incident_id=fields["incident_id"],
        )

    async def read(
        self,
        consumer: str,
        count: int = 1,
        block_ms: int = 2000,
    ) -> list[StreamJob]:

        rows = await self.redis.xreadgroup(
            groupname=self.group,
            consumername=consumer,
            streams={self.stream: ">"},
            count=count,
            block=block_ms,
        )

        return [
            self.decode(message_id, fields)
            for _, messages in rows
            for message_id, fields in messages
        ]

    async def acknowledge(
        self,
        message_id: str,
    ) -> int:

        return await self.redis.xack(
            self.stream,
            self.group,
            message_id,
        )

    async def reclaim(
        self,
        consumer: str,
        min_idle_ms: int = 600000,
        cursor: str = "0-0",
        count: int = 10,
    ):

        result = await self.redis.xautoclaim(
            self.stream,
            self.group,
            consumer,
            min_idle_time=min_idle_ms,
            start_id=cursor,
            count=count,
        )

        next_cursor = result[0]
        messages = result[1]
        deleted = result[2] if len(result) > 2 else []

        jobs = [
            self.decode(message_id, fields)
            for message_id, fields in messages
        ]

        return next_cursor, jobs, deleted

    async def pending(self):
        return await self.redis.xpending(
            self.stream,
            self.group,
        )

    async def close(self):
        await self.redis.aclose()
