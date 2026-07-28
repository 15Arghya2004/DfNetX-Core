"""
validation/test_engineering_audit.py

Engineering Audit Failure Scenario Simulations for DfNetX V10.
"""
import unittest
import time
import json
import sqlite3
from dfnetx_core.event_bus.queue import MemoryQueue, BaseQueue
from dfnetx_core.event_bus.worker import IngestionWorker, RUNNING, STOPPED, FAILED
from dfnetx_core.threat_engine.correlation.correlation_engine import CorrelationEngine
from dfnetx_core.storage.event_store import get_event_store
from dfnetx_core.threat_engine.rdf_runtime.rdf_validator import RDFValidator

class MockThreatEngineCrash:
    def process_scef_event(self, msg):
        raise ValueError("Fatal process crash simulation")

class MockQueueCrash(BaseQueue):
    def push(self, payload: dict) -> None: pass
    def pop(self, timeout: float = 1.0) -> dict:
        raise RuntimeError("Fatal Queue Connection Crash")
    def acknowledge(self, message_id: str) -> None: pass
    def size(self) -> int: return 0
    def is_full(self) -> bool: return False
    def peek(self) -> dict: return None
    def purge(self) -> None: pass
    def stats(self) -> dict: return {}

class TestEngineeringAudit(unittest.TestCase):
    def setUp(self):
        self.db = get_event_store()
        conn = self.db._connect()
        conn.execute("DELETE FROM dlq_events")
        conn.execute("DELETE FROM correlation_chains")
        conn.execute("DELETE FROM assets")
        conn.commit()
        conn.close()

    def test_queue_overflow_throttling(self):
        # 1. Simulate queue overflow under high load
        queue = MemoryQueue()
        queue.backpressure_limit = 5
        
        for i in range(5):
            queue.push({"event_id": f"evt-{i}", "source": "bench"})
            
        self.assertEqual(queue.size(), 5)
        self.assertTrue(queue.is_full())
        
        # Verify that pushing beyond backpressure throws RuntimeError (throttling)
        with self.assertRaises(RuntimeError):
            queue.push({"event_id": "evt-overflow", "source": "bench"})
            
        stats = queue.stats()
        self.assertEqual(stats["dropped_events"], 1)
        self.assertEqual(stats["queue_health"], "congested")

    def test_worker_crash_handling(self):
        # 2. Verify worker changes state to FAILED upon unhandled outer loop crash
        queue = MockQueueCrash()
        engine = MockThreatEngineCrash()
        
        worker = IngestionWorker(engine)
        worker.queue = queue
        
        worker.start()
        
        # Let worker process it and crash on queue.pop()
        time.sleep(0.5)
        
        # Verify worker status is FAILED
        self.assertEqual(worker.status, FAILED)
        worker.stop()

    def test_invalid_telemetry_routing(self):
        # 3. Corrupt telemetry should be isolated
        engine = MockThreatEngineCrash()
        worker = IngestionWorker(engine)
        worker.start()
        
        # Push invalid event
        worker.queue.push({"event_id": "invalid-payload-1", "source": "suricata-sensor"})
        time.sleep(0.5)
        
        # Verify it went into the DLQ
        dlq = self.db.get_dlq_events()
        self.assertTrue(any(e["event_id"] == "invalid-payload-1" for e in dlq))
        
        worker.stop()

    def test_invalid_rules_validation(self):
        # 4. Compiling invalid rules should fail validation
        validator = RDFValidator()
        invalid_rule = {
            "rule_id": "not-a-uuid",
            "name": "Invalid Rule Test",
            "severity": None # Missing severity schema type
        }
        ok, err = validator.validate_dict(invalid_rule)
        self.assertFalse(ok)

if __name__ == "__main__":
    unittest.main()
