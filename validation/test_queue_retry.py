"""
validation/test_queue_retry.py

Unit tests to verify BaseQueue interfaces, IngestionWorker lifecycle states,
retry attempts, and Dead Letter Queue database logs.
"""
import os
import unittest
import time
from dfnetx_core.config.settings import get_settings
from dfnetx_core.event_bus.queue import get_event_queue, MemoryQueue
from dfnetx_core.event_bus.worker import IngestionWorker, RUNNING, STOPPED
from dfnetx_core.storage.event_store import get_event_store

class FakeThreatEngine:
    def __init__(self, fail_event_id=None):
        self.fail_event_id = fail_event_id
        self.processed = []

    def process_scef_event(self, raw_event: dict) -> list:
        event_id = raw_event.get("event_id") or raw_event.get("_msg_id")
        if event_id == self.fail_event_id:
            raise RuntimeError("Simulated processing error for test")
        self.processed.append(raw_event)
        return []

class TestQueueAndWorker(unittest.TestCase):
    def setUp(self):
        self.db = get_event_store()
        self.queue = get_event_queue()
        self.queue.purge()

    def test_queue_interfaces(self):
        # Verify push, pop, size, peek, is_full, stats
        self.assertEqual(self.queue.size(), 0)
        self.assertFalse(self.queue.is_full())
        
        payload = {"event_id": "test-1", "value": "A"}
        self.queue.push(payload)
        
        self.assertEqual(self.queue.size(), 1)
        peeked = self.queue.peek()
        self.assertEqual(peeked["event_id"], "test-1")
        
        stats = self.queue.stats()
        self.assertEqual(stats["queue_length"], 1)
        
        popped = self.queue.pop()
        self.assertEqual(popped["event_id"], "test-1")
        self.assertEqual(self.queue.size(), 0)
        
        self.queue.push({"event_id": "test-2"})
        self.queue.purge()
        self.assertEqual(self.queue.size(), 0)

    def test_worker_pool_starts_multiple_threads(self):
        engine = FakeThreatEngine()
        worker = IngestionWorker(engine)
        worker.workers_count = 2
        worker.start()
        time.sleep(0.2)
        self.assertEqual(worker.status, RUNNING)
        self.assertEqual(len(worker._threads), 2)
        worker.stop()
        self.assertEqual(worker.status, STOPPED)

    def test_default_queue_workers_scale_to_four(self):
        os.environ.pop("QUEUE_WORKERS", None)
        get_settings.cache_clear()
        settings = get_settings()
        self.assertEqual(settings.QUEUE_WORKERS, 4)
        get_settings.cache_clear()

    def test_worker_lifecycle_and_dlq(self):
        # Setup fake threat engine that will fail on specific event ID
        engine = FakeThreatEngine(fail_event_id="fail-me")
        worker = IngestionWorker(engine)
        
        self.assertEqual(worker.status, STOPPED)
        worker.start()
        
        # Give worker a brief moment to transition to RUNNING
        time.sleep(0.2)
        self.assertEqual(worker.status, RUNNING)
        
        # 1. Test successful process execution
        success_event = {"event_id": "success-1", "source": "test", "severity": "low"}
        self.queue.push(success_event)
        time.sleep(0.5)
        self.assertEqual(len(engine.processed), 1)

        # 2. Test failed processing triggers retry policy and routes to DLQ
        fail_event = {"event_id": "fail-me", "source": "test-failed", "severity": "critical"}
        self.queue.push(fail_event)
        
        # Wait for retries (3 retries default) to exhaust and route to DLQ
        time.sleep(1.0)
        
        # Verify details inside DLQ database table
        dlq_events = self.db.get_dlq_events(limit=10)
        found = [e for e in dlq_events if e["event_id"] == "fail-me"]
        self.assertTrue(len(found) > 0)
        self.assertEqual(found[0]["connector"], "test-failed")
        self.assertIn("Simulated processing error for test", found[0]["error_details"])
        
        worker.stop()
        self.assertEqual(worker.status, STOPPED)

if __name__ == "__main__":
    unittest.main()
