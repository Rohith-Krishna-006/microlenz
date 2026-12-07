"""Offline dispatcher contract tests; no API, database or network required."""
import asyncio
import unittest
from types import SimpleNamespace

from app.services.stream_dispatch import dispatch_once


class FakePipe:
    def __init__(self, redis):
        self.redis = redis
        self.ops = []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        pass

    def xack(self, stream, group, *ids):
        self.ops.append((self.redis.pending, ids))

    def xdel(self, stream, *ids):
        self.ops.append((self.redis.messages, ids))

    async def execute(self):
        for store, ids in self.ops:
            for mid in ids:
                store.pop(mid, None)


class FakeQueue:
    stream = "test-stream"
    group = "test-group"

    def __init__(self):
        self.redis = self
        self.messages = {}
        self.pending = {}
        self.dlq = []
        self.next = 0
        self.fail_dlq = False

    def pipeline(self, transaction=True):
        return FakePipe(self)

    async def enqueue(self, job_id, incident_id):
        self.next += 1
        mid = f"{self.next}-0"
        self.messages[mid] = dict(job_id=job_id, incident_id=incident_id)
        return mid

    async def xreadgroup(self, group, consumer, streams, count):
        cursor = streams[self.stream]
        if cursor == "0":
            selected = list(self.pending.items())[:count]
        else:
            selected = [(k, v) for k, v in self.messages.items() if k not in self.pending][:count]
            self.pending.update(selected)
        return [(self.stream, selected)] if selected else []

    def decode(self, message_id, fields):
        if set(fields) != {"job_id", "incident_id"}:
            raise ValueError("bad fields")
        return SimpleNamespace(message_id=message_id, **fields)

    async def xadd(self, stream, fields, **kwargs):
        if self.fail_dlq:
            raise RuntimeError("DLQ unavailable")
        self.dlq.append(fields)


class DispatcherTests(unittest.IsolatedAsyncioTestCase):
    async def test_fifo_and_concurrency_100(self):
        q = FakeQueue()
        ids = [f"INC-{900000+i}" for i in range(100)]
        db = dict.fromkeys(ids, "pending")
        entered = []
        active = peak = 0

        async def pending(limit):
            return [i for i in ids if db[i] == "pending"][:limit]

        async def run(i):
            nonlocal active, peak
            entered.append(i)
            active += 1
            peak = max(peak, active)
            await asyncio.sleep(0)
            db[i] = "analysed"
            active -= 1
            return db[i]

        while await dispatch_once(q, pending, run, 3, "test-dlq"):
            pass
        self.assertEqual(entered, ids)
        self.assertEqual(peak, 3)
        self.assertEqual(set(db.values()), {"analysed"})
        self.assertFalse(q.pending or q.messages)

    async def test_interrupted_commit_and_duplicate_delivery(self):
        q = FakeQueue()
        i = "INC-900001"
        await q.enqueue("a"*32, i)
        await q.enqueue("b"*32, i)
        await q.xreadgroup(q.group, "stable", {q.stream: ">"}, count=2)
        calls = []

        async def pending(limit):
            self.fail("Unexpected relay")

        async def run(incident_id):
            calls.append(incident_id)
            return "analysed"  # DB committed before a simulated process interruption

        await dispatch_once(q, pending, run, 3, "dlq")
        self.assertEqual(calls, [i])
        self.assertFalse(q.pending or q.messages)

    async def test_retry_then_dead_letter(self):
        q = FakeQueue()
        outcomes = iter(["pending", "pending", "failed"])
        state = "pending"

        async def pending(limit):
            return ["INC-900002"] if state == "pending" else []

        async def run(i):
            nonlocal state
            state = next(outcomes)
            return state

        for _ in range(3):
            self.assertTrue(await dispatch_once(q, pending, run, 1, "dlq"))
        self.assertFalse(await dispatch_once(q, pending, run, 1, "dlq"))
        self.assertEqual(len(q.dlq), 1)
        self.assertFalse(q.pending or q.messages)

    async def test_no_ack_if_db_or_dlq_fails(self):
        q = FakeQueue()
        async def pending(limit):
            return ["INC-900003"]
        async def fail(i):
            raise RuntimeError("DB unavailable")
        with self.assertRaises(RuntimeError):
            await dispatch_once(q, pending, fail, 1, "dlq")
        self.assertEqual(len(q.pending), 1)
        async def failed(i):
            return "failed"
        q.fail_dlq = True
        with self.assertRaises(RuntimeError):
            await dispatch_once(q, pending, failed, 1, "dlq")
        self.assertEqual(len(q.pending), 1)
        q.fail_dlq = False
        await dispatch_once(q, pending, failed, 1, "dlq")
        self.assertFalse(q.pending or q.messages)

    async def test_redis_loss_replays_pending(self):
        q = FakeQueue()
        calls = []
        async def pending(limit):
            return ["INC-900004"]
        async def run(i):
            calls.append(i)
            return "analysed"
        await dispatch_once(q, pending, run, 1, "dlq")
        self.assertEqual(calls, ["INC-900004"])

    async def test_poison_message_dropped_without_processing(self):
        q = FakeQueue()
        q.messages["1-0"] = {"unexpected": "synthetic"}
        async def pending(limit):
            return []
        async def run(i):
            self.fail("Poison message processed")
        self.assertFalse(await dispatch_once(q, pending, run, 1, "dlq"))
        self.assertFalse(q.pending or q.messages)


if __name__ == "__main__":
    unittest.main()
