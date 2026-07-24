"""
dfnetx_core/ml_engine/feature_store.py
SQLite-backed feature store with memory cache to hold and serve entity profile stats.
"""
import os
import json
import sqlite3
import logging
from datetime import datetime, timezone
from dfnetx_core.ml_engine.config import ML_DIR

logger = logging.getLogger("dfnetx.ml.feature_store")

class FeatureStore:
    def __init__(self, db_path: str = None):
        self.db_path = db_path or os.path.join(ML_DIR, "features.db")
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        self._init_db()
        self._cache = {}

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self):
        conn = self._connect()
        try:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS entity_features (
                    entity_key TEXT PRIMARY KEY,
                    feature_blob TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
            """)
            conn.commit()
        finally:
            conn.close()

    def get_entity_features(self, entity_key: str) -> dict:
        """Returns entity features. Utilizes memory cache, fallbacks to SQLite db."""
        if entity_key in self._cache:
            return self._cache[entity_key]

        conn = self._connect()
        try:
            row = conn.execute("SELECT feature_blob FROM entity_features WHERE entity_key = ?", (entity_key,)).fetchone()
            if row:
                feat = json.loads(row["feature_blob"])
                self._cache[entity_key] = feat
                return feat
        except Exception as e:
            logger.error(f"[FeatureStore] Failed to read entity {entity_key}: {e}")
        finally:
            conn.close()

        # Return default profile state if entity is completely new
        default_feat = {
            "historical_alert_count": 0,
            "seen_tactics": [],
            "last_risk_score": 0.0,
            "average_risk_score": 0.0,
            "first_seen": datetime.now(timezone.utc).isoformat(),
            "last_seen": datetime.now(timezone.utc).isoformat(),
            "frequency_1m": 0,
            "process_count": 0,
        }
        self._cache[entity_key] = default_feat
        return default_feat

    def save_entity_features(self, entity_key: str, feat: dict):
        """Saves features to both memory cache and SQLite db."""
        self._cache[entity_key] = feat
        conn = self._connect()
        try:
            conn.execute("""
                INSERT OR REPLACE INTO entity_features (entity_key, feature_blob, updated_at)
                VALUES (?, ?, ?)
            """, (
                entity_key,
                json.dumps(feat),
                datetime.now(timezone.utc).isoformat()
            ))
            conn.commit()
        except Exception as e:
            logger.error(f"[FeatureStore] Failed to write entity {entity_key}: {e}")
        finally:
            conn.close()
