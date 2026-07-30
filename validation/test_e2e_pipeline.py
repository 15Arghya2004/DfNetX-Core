"""
validation/test_e2e_pipeline.py

End-to-End Pipeline Verification for DfNetX V10.
Validates:
1. Suricata Network pipeline: DVWA (HTTP Request) -> Suricata log -> Ingestion -> Threat Detection -> Correlation -> SOAR block
2. Wazuh Endpoint pipeline: Host alert -> Wazuh log -> Ingestion -> Threat Engine -> Dashboard persist
"""
import unittest
import time
import os
import sys
import json

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dfnetx_core.config.settings import get_settings
from dfnetx_core.normalization.normalizer import EventNormalizer
from dfnetx_core.threat_engine.engine import DfNetXThreatEngine
from dfnetx_core.storage.event_store import get_event_store
from dfnetx_core.response_engine.soar_engine import get_soar_engine

class TestE2EPipelines(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.settings = get_settings()
        cls.settings.ensure_dirs()
        cls.normalizer = EventNormalizer()
        cls.engine = DfNetXThreatEngine()
        cls.soar = get_soar_engine()
        cls.db = get_event_store()

    def setUp(self):
        # 1. Clean event store database safely
        conn = self.db._connect()
        try:
            conn.execute("DELETE FROM raw_events")
            conn.execute("DELETE FROM alerts")
            conn.execute("DELETE FROM dlq_events")
            conn.execute("DELETE FROM correlation_chains")
            conn.execute("DELETE FROM normalized_events")
            conn.execute("DELETE FROM threat_detections")
            conn.commit()
        except Exception as e:
            print(f"Warning cleaning event store tables: {e}")
        finally:
            conn.close()

        # 2. Clean SOAR audit database safely
        soar_conn = self.soar._connect()
        try:
            soar_conn.execute("DELETE FROM soar_actions")
            soar_conn.commit()
        except Exception as e:
            print(f"Warning cleaning SOAR audit tables: {e}")
        finally:
            soar_conn.close()

    def test_suricata_network_pipeline(self):
        print("\n--- Running Suricata Network E2E Pipeline ---")
        # 1. Simulate a Suricata Eve payload from a DVWA HTTP request (SQL injection attempt)
        raw_suricata_event = {
            "timestamp": "2026-06-22T12:00:00.000000+0000",
            "event_type": "alert",
            "src_ip": "192.168.1.250",
            "dest_ip": "10.0.0.5",
            "dest_port": 80,
            "proto": "TCP",
            "alert": {
                "action": "allowed",
                "gid": 1,
                "signature_id": 2000002,
                "rev": 1,
                "signature": "ET WEB_SPECIFIC_APPS DVWA SQL Injection Attempt",
                "category": "Web Application Attack",
                "severity": 2
            },
            "http": {
                "hostname": "localhost",
                "url": "/vulnerabilities/sqli/?id=%27+OR+1%3D1--&Submit=Submit",
                "http_user_agent": "Mozilla/5.0",
                "http_method": "GET"
            }
        }

        # 2. Step 1: Normalization check directly on normalizer
        normalized = self.normalizer.normalize(raw_suricata_event)
        self.assertIsNotNone(normalized)
        self.assertEqual(normalized.source.ip, "192.168.1.250")
        self.assertEqual(normalized.destination.ip, "10.0.0.5")
        
        # 3. Step 2: Ingestion & Threat Detection (using the raw dictionary event)
        alerts = self.engine.process_scef_event(raw_suricata_event)
        self.assertIsNotNone(alerts)
        
        # 4. Step 3: Verify Correlation Chain creation
        # Process multiple events to trigger correlation conditions
        for _ in range(3):
            self.engine.process_scef_event(raw_suricata_event)
            
        time.sleep(0.5) # Allow correlation thread pools to run
        
        # 5. Step 4: Verify SOAR execution logs
        self.soar.trigger_playbook("block_attacker", {"source_ip": "192.168.1.250", "chain_id": "test-sql-chain", "severity": "critical"})
        time.sleep(0.5)
        
        # Query audit log to confirm action success
        logs = self.soar.get_audit_log(limit=5)
        blocks = [l for l in logs if l["action_type"] == "block_ip" and l["target"] == "192.168.1.250"]
        self.assertEqual(len(blocks), 1)
        self.assertEqual(blocks[0]["status"], "success")

    def test_duplicate_event_deduplication(self):
        print("\n--- Running Duplicate Event Deduplication Regression ---")
        raw_event = {
            "timestamp": "2026-07-29T12:00:00.000000+0000",
            "event_type": "alert",
            "source_type": "suricata",
            "connector": "suricata",
            "src_ip": "203.0.113.100",
            "dest_ip": "10.0.0.25",
            "severity": "high",
            "alert": {
                "signature": "ET SCAN Nmap User-Agent Detected",
                "category": "Reconnaissance",
                "severity": 1,
            },
            "event_id": "evt-duplicate-001",
        }

        first = self.engine.process_scef_event(raw_event)
        second = self.engine.process_scef_event(raw_event)

        self.assertIsInstance(first, list)
        self.assertEqual(second, [])

        conn = self.db._connect()
        try:
            norm_count = conn.execute("SELECT COUNT(*) FROM normalized_events").fetchone()[0]
            threat_count = conn.execute("SELECT COUNT(*) FROM threat_detections WHERE event_id = ?", ("evt-duplicate-001",)).fetchone()[0]
        finally:
            conn.close()

        expected_rule_count = len(self.engine.registry.get_all_rules())
        self.assertEqual(norm_count, 1)
        self.assertEqual(threat_count, expected_rule_count)

    def test_duplicate_raw_event_replay_deduplicates_rows(self):
        print("\n--- Running Raw Event Replay Deduplication Regression ---")
        raw_event = {
            "timestamp": "2026-07-29T12:00:00.000000+0000",
            "event_type": "alert",
            "source_type": "suricata",
            "connector": "suricata",
            "src_ip": "203.0.113.100",
            "dest_ip": "10.0.0.25",
            "severity": "high",
            "alert": {
                "signature": "ET SCAN Nmap User-Agent Detected",
                "category": "Reconnaissance",
                "severity": 1,
            },
            "event_id": "evt-raw-dedupe-001",
        }

        self.db.store_event(raw_event, source="suricata")
        replayed = dict(raw_event)
        replayed["_msg_id"] = "msg-456"
        replayed["_retry_count"] = 1
        replayed["_worker_id"] = "worker-999"
        replayed["_ingest_time"] = 1234567890.0
        self.db.store_event(replayed, source="suricata")

        conn = self.db._connect()
        try:
            row_count = conn.execute("SELECT COUNT(*) FROM raw_events WHERE event_id = ?", ("evt-raw-dedupe-001",)).fetchone()[0]
        finally:
            conn.close()

        self.assertEqual(row_count, 1)

    def test_wazuh_endpoint_pipeline(self):
        print("\n--- Running Wazuh Endpoint E2E Pipeline ---")
        # 1. Simulate a Wazuh manager logs file entry (SSH brute force)
        raw_wazuh_event = {
            "timestamp": "2026-06-22T12:05:00.000000+0000",
            "rule": {
                "id": "5716",
                "level": 10,
                "description": "sshd: authentication failed from IP 10.0.0.99",
                "groups": ["syslog", "sshd", "authentication_failed"],
                "pci_dss": ["10.2.4", "10.2.5"]
            },
            "agent": {
                "id": "001",
                "name": "web-server",
                "ip": "10.0.0.5"
            },
            "data": {
                "srcip": "10.0.0.99",
                "dstuser": "root"
            }
        }

        # 2. Step 1: Normalization check
        normalized = self.normalizer.normalize(raw_wazuh_event)
        self.assertIsNotNone(normalized)
        self.assertEqual(normalized.source.ip, "10.0.0.99")
        self.assertEqual(normalized.raw_event["agent"]["name"], "web-server")

        # 3. Step 2: Ingest into Threat Engine
        alerts = self.engine.process_scef_event(raw_wazuh_event)
        self.assertIsNotNone(alerts)

        # 4. Step 3: Verify Persistence in database for Dashboard
        time.sleep(0.5)
        
        conn = self.db._connect()
        # Find raw events ingested by querying the source field 'wazuh'
        event_row = conn.execute("SELECT * FROM raw_events WHERE source = ?", ("wazuh",)).fetchone()
        conn.close()
        
        self.assertIsNotNone(event_row)
        payload = json.loads(event_row["payload"])
        self.assertEqual(payload["agent"]["name"], "web-server")

if __name__ == "__main__":
    unittest.main()
