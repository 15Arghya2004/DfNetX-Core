"""
validation/test_soar_engine.py

Unit tests to verify asynchronous SOAREngine playbook triggers and audit logs.
"""
import unittest
import time
import os
import sqlite3
from dfnetx_core.response_engine.soar_engine import SOAREngine

class TestSOAREngine(unittest.TestCase):
    def setUp(self):
        # Create a fresh engine instance
        self.engine = SOAREngine(num_workers=2)
        # Clear soar_actions table to ensure test isolation
        conn = self.engine._connect()
        conn.execute("DELETE FROM soar_actions")
        conn.commit()
        conn.close()

    def tearDown(self):
        self.engine.running = False
        self.engine.subscriber.stop()

    def test_playbook_execution_and_audit(self):
        # 1. Verify initial status
        status = self.engine.get_status()
        self.assertEqual(status["queue_depth"], 0)
        self.assertEqual(status["workers"], 2)

        # 2. Trigger block playbook asynchronously
        context = {
            "source_ip": "192.168.1.99",
            "chain_id": "CHN-TEST-SOAR",
            "severity": "critical"
        }
        self.engine.trigger_playbook("block_attacker", context)

        # Give background worker threads a brief moment to pick up and process task
        time.sleep(1.0)

        # Verify task was processed and popped off queue
        self.assertEqual(self.engine.get_status()["queue_depth"], 0)

        # 3. Verify audit log entry in SQLite
        logs = self.engine.get_audit_log(limit=5)
        found = [l for l in logs if l["target"] == "192.168.1.99"]
        
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["action_type"], "block_ip")
        self.assertEqual(found[0]["status"], "success")
        self.assertEqual(found[0]["incident_id"], "CHN-TEST-SOAR")

if __name__ == "__main__":
    unittest.main()
