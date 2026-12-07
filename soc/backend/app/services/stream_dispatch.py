"""Bounded Redis relay for the durable PostgreSQL pending-status queue.

One coordinator, one stable consumer; no other producer may write this stream.
The database remains authoritative. A Redis loss is recoverable by scanning pending rows.
"""
from __future__ import annotations

import asyncio
import logging
from uuid import uuid4

log = logging.getLogger(__name__)
CONSUMER = "microlenz-ec2-coordinator"
ACK_STATES = {"analysed", "ml_only", "review", "failed", "pending", "missing", "ineligible"}


async def _read(q, count, cursor):
    rows = await q.redis.xreadgroup(q.group, CONSUMER, {q.stream: cursor}, count=count)
    jobs = []
    for _, messages in rows:
        for message_id, fields in messages:
            try:
                jobs.append(q.decode(message_id, fields))
            except (ValueError, TypeError, KeyError):
                # Do not copy potentially sensitive malformed content to logs/DLQ.
                async with q.redis.pipeline(transaction=True) as pipe:
                    pipe.xack(q.stream, q.group, message_id)
                    pipe.xdel(q.stream, message_id)
                    await pipe.execute()
                log.warning("Discarded invalid or deleted stream message")
    return jobs


async def _finish(q, jobs, status, dlq):
    if status not in ACK_STATES:
        raise RuntimeError("No durable acknowledgement state")
    if status == "failed":
        # A Redis MULTI runtime error does not roll back later commands. Write the
        # DLQ before ACK, so an OOM/error leaves the original delivery recoverable.
        # A crash in this gap can duplicate DLQ entries; job_id is the dedup key.
        await q.redis.xadd(dlq, {"incident_id": jobs[0].incident_id,
                                "job_id": jobs[0].job_id,
                                "reason": "analysis_failed"}, maxlen=1000, approximate=False)
    async with q.redis.pipeline(transaction=True) as pipe:
        ids = [j.message_id for j in jobs]
        pipe.xack(q.stream, q.group, *ids)
        pipe.xdel(q.stream, *ids)
        await pipe.execute()


async def dispatch_once(q, pending_ids, run_job, workers: int, dlq: str) -> bool:
    """Deliver outstanding messages before relaying new rows. At most workers in flight.

    run_job returns only after DB commit (or a verified terminal state). A retry
    persists pending before ACK of the old delivery; the next scan republishes it.
    """
    if not 1 <= workers <= 3:
        raise ValueError("Invalid worker limit")
    jobs = await _read(q, workers, "0")  # same stable consumer across restarts
    if not jobs:
        jobs = await _read(q, workers, ">")
    if not jobs:
        ids = await pending_ids(workers)
        for incident_id in ids:
            await q.enqueue(uuid4().hex, incident_id)
        jobs = await _read(q, workers, ">") if ids else []
    if not jobs:
        return False
    groups = {}
    for job in jobs:
        groups.setdefault(job.incident_id, []).append(job)

    async def handle(group):
        status = await run_job(group[0].incident_id)
        await _finish(q, group, status, dlq)

    # Let all siblings settle before the coordinator can recover analysing rows.
    results = await asyncio.gather(*(handle(group) for group in groups.values()),
                                   return_exceptions=True)
    if any(isinstance(result, BaseException) for result in results):
        raise RuntimeError("Stream batch incomplete; durable recovery required")
    return True
