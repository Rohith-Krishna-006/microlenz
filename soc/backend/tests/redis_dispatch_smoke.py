"""Real Redis + synthetic durable state. No PostgreSQL or LLM calls."""
import asyncio
from pathlib import Path
from uuid import uuid4

from app.services.stream_queue import StreamQueue
from app.services.stream_dispatch import dispatch_once, CONSUMER


async def main():
    url = Path('.redis-queue-url').read_text().strip()
    prefix = 'microlenz:test:dispatch:' + uuid4().hex
    q = StreamQueue(url, stream=prefix, group='test-dispatch')
    dlq = prefix + ':dlq'
    try:
        await q.initialize()
        ids = [f'INC-{900000 + i}' for i in range(100)]
        state = dict.fromkeys(ids, 'pending')
        order = []
        peak = active = 0

        async def pending(limit):
            return [i for i in ids if state[i] == 'pending'][:limit]

        async def run(i):
            nonlocal peak, active
            if state[i] != 'pending':
                return state[i]
            order.append(i)
            active += 1
            peak = max(peak, active)
            await asyncio.sleep(0.01)
            state[i] = 'analysed'
            active -= 1
            return 'analysed'

        for _ in range(110):
            if not await dispatch_once(q, pending, run, 3, dlq):
                break
        assert order == ids and peak == 3
        assert await q.redis.xlen(q.stream) == 0
        assert (await q.pending())['pending'] == 0
        print('100 synthetic jobs, FIFO start order, peak concurrency=3: PASS')

        # Simulate DB success followed by a crash before Redis ACK.
        i = ids[0]
        await q.enqueue(uuid4().hex, i)
        await q.read(CONSUMER)
        await dispatch_once(q, pending, run, 1, dlq)
        assert len(order) == 100 and (await q.pending())['pending'] == 0
        print('Committed job redelivery without repeated execution: PASS')

        # DB is the durable source even if the stream is lost.
        state[i] = 'pending'
        await q.enqueue(uuid4().hex, i)
        await q.redis.delete(q.stream)
        await q.initialize()
        await dispatch_once(q, pending, run, 1, dlq)
        assert state[i] == 'analysed' and len(order) == 101
        print('Deleted test stream reconstructed from pending state: PASS')

        # Retry twice then persist a failed state before DLQ/ACK.
        state[i] = 'pending'
        outcomes = iter(['pending', 'pending', 'failed'])
        async def retry_job(j):
            state[j] = next(outcomes)
            return state[j]
        for _ in range(3):
            assert await dispatch_once(q, pending, retry_job, 1, dlq)
        assert await q.redis.xlen(dlq) == 1
        assert await q.redis.xlen(q.stream) == 0
        assert (await q.pending())['pending'] == 0
        print('Bounded retry simulation, DLQ and ACK: PASS')
        print('REAL REDIS TRANSPORT SMOKE: PASS (no database or Anthropic calls)')
    finally:
        try:
            await q.redis.delete(q.stream, dlq)
        finally:
            await q.close()


if __name__ == '__main__':
    asyncio.run(main())
