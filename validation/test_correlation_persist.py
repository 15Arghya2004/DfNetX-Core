"""
validation/test_correlation_persist.py

Unit tests to verify persistent correlation state caching and reload on startup.
"""
import unittest
import time
import sys
from dfnetx_core.threat_engine.correlation.correlation_engine import CorrelationEngine
from dfnetx_core.storage.event_store import get_event_store

class TestCorrelationPersist(unittest.TestCase):
    def setUp(self):
        print("setUp starting...")
        sys.stdout.flush()
        self.db = get_event_store()
        print("got event store...")
        sys.stdout.flush()
        # Clean up existing correlation chains in db to ensure isolation
        conn = self.db._connect()
        print("connected to db...")
        sys.stdout.flush()
        conn.execute("DELETE FROM correlation_chains")
        conn.commit()
        conn.close()
        print("setUp completed.")
        sys.stdout.flush()

    def test_correlation_persistence_and_reload(self):
        print("test starting...")
        sys.stdout.flush()
        engine_1 = CorrelationEngine()
        print("engine_1 initialized...")
        sys.stdout.flush()
        
        # 1. Ingest alert to initialize bucket and save state
        alert_1 = {
            "alert_id": "alert-x",
            "source_ip": "10.0.0.100",
            "severity": "medium",
            "risk_score": 65.0,
            "threat_category": "Lateral Movement",
            "rule_name": "Suspicious Login"
        }
        
        print("ingesting alert...")
        sys.stdout.flush()
        engine_1.ingest_alert(alert_1, source_type="wazuh")
        print("alert ingested...")
        sys.stdout.flush()
        
        # Give a brief moment for database writes
        time.sleep(0.5)
        
        # Verify that correlation chain was written to SQLite
        print("getting active chains...")
        sys.stdout.flush()
        chains = self.db.get_active_correlation_chains()
        print(f"chains retrieved: {chains}")
        sys.stdout.flush()
        self.assertEqual(len(chains), 1)
        self.assertEqual(chains[0]["source_ip"], "10.0.0.100")
        
        # 2. Simulate container restart by instantiating new correlation engine
        print("initializing engine_2...")
        sys.stdout.flush()
        engine_2 = CorrelationEngine()
        print("engine_2 initialized...")
        sys.stdout.flush()
        
        # Verify that engine_2 successfully reloaded active buckets from DB
        active_buckets = engine_2.get_active_buckets()
        print(f"active buckets: {active_buckets}")
        sys.stdout.flush()
        self.assertEqual(len(active_buckets), 1)
        self.assertEqual(active_buckets[0]["source_ip"], "10.0.0.100")
        self.assertEqual(active_buckets[0]["alert_count"], 1)
        self.assertEqual(active_buckets[0]["max_risk"], 65.0)
        print("test completed successfully!")
        sys.stdout.flush()

if __name__ == "__main__":
    unittest.main()
