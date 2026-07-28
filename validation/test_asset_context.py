"""
validation/test_asset_context.py

Unit tests to verify db-backed asset context enrichment and dynamic tag criticality boosts.
"""
import unittest
from dfnetx_core.threat_engine.scoring.asset_context import AssetContextManager
from dfnetx_core.storage.event_store import get_event_store

class TestAssetContext(unittest.TestCase):
    def setUp(self):
        self.db = get_event_store()
        # Clean up assets table in db to ensure isolation
        conn = self.db._connect()
        conn.execute("DELETE FROM assets")
        conn.commit()
        conn.close()
        
        self.manager = AssetContextManager()

    def test_db_lookup_and_tag_criticality_boost(self):
        # 1. Store asset with low explicit criticality ('low' -> 0.3) but a critical tag ('database' -> 0.9)
        self.db.store_asset(
            ip_address="192.168.10.150",
            hostname="test-server-01",
            criticality="low",
            owner="db-admins",
            tags="database, production"
        )
        
        # 2. Retrieve asset details through context manager
        asset = self.manager.get_asset("192.168.10.150")
        
        # Verify basic attributes
        self.assertIsNotNone(asset)
        self.assertEqual(asset["hostname"], "test-server-01")
        self.assertEqual(asset["owner"], "db-admins")
        self.assertEqual(asset["tags"], ["database", "production"])
        
        # Verify tag criticality boost (explicit 'low' was 0.3, but 'database' tag boosted to 0.9)
        self.assertEqual(asset["criticality"], 0.9)

    def test_default_fallback(self):
        # Query unknown asset
        asset = self.manager.get_asset("192.168.99.99")
        self.assertIsNotNone(asset)
        self.assertEqual(asset["hostname"], "unknown")
        self.assertEqual(asset["criticality"], 0.3)

if __name__ == "__main__":
    unittest.main()
