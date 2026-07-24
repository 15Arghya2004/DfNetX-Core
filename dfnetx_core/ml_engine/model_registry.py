"""
dfnetx_core/ml_engine/model_registry.py
Model Registry backed by a local SQLite database to store version, status, and rollback targets.
"""
import sqlite3
import json
import logging
from datetime import datetime, timezone
from dfnetx_core.ml_engine.config import REGISTRY_DB_PATH

logger = logging.getLogger("dfnetx.ml.registry")

class ModelRegistry:
    def __init__(self):
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(REGISTRY_DB_PATH, timeout=10)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self):
        conn = self._connect()
        try:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS model_registry (
                    version             TEXT PRIMARY KEY,
                    algorithm           TEXT NOT NULL,
                    trained_at          TEXT NOT NULL,
                    feature_schema_ver  TEXT NOT NULL,
                    metrics             TEXT NOT NULL,
                    checkpoint_path     TEXT NOT NULL,
                    active              INTEGER DEFAULT 0
                )
            """)
            conn.commit()
        finally:
            conn.close()

    def register_model(self, version: str, algorithm: str, feature_schema_ver: str, metrics: dict, checkpoint_path: str):
        conn = self._connect()
        try:
            conn.execute("""
                INSERT OR REPLACE INTO model_registry
                    (version, algorithm, trained_at, feature_schema_ver, metrics, checkpoint_path, active)
                VALUES (?, ?, ?, ?, ?, ?, 0)
            """, (
                version,
                algorithm,
                datetime.now(timezone.utc).isoformat(),
                feature_schema_ver,
                json.dumps(metrics),
                checkpoint_path
            ))
            conn.commit()
            logger.info(f"[Registry] Registered model version {version}")
        finally:
            conn.close()

    def set_active(self, version: str):
        conn = self._connect()
        try:
            conn.execute("UPDATE model_registry SET active = 0")
            conn.execute("UPDATE model_registry SET active = 1 WHERE version = ?", (version,))
            conn.commit()
            logger.info(f"[Registry] Model version {version} is now set as active.")
        finally:
            conn.close()

    def get_active(self) -> dict:
        conn = self._connect()
        try:
            row = conn.execute("SELECT * FROM model_registry WHERE active = 1").fetchone()
            if row:
                res = dict(row)
                res["metrics"] = json.loads(res["metrics"])
                return res
            return None
        finally:
            conn.close()

    def get_all(self) -> list:
        conn = self._connect()
        try:
            rows = conn.execute("SELECT * FROM model_registry ORDER BY trained_at DESC").fetchall()
            res = []
            for r in rows:
                d = dict(r)
                d["metrics"] = json.loads(d["metrics"])
                res.append(d)
            return res
        finally:
            conn.close()

    def get_version(self, version: str) -> dict:
        conn = self._connect()
        try:
            row = conn.execute("SELECT * FROM model_registry WHERE version = ?", (version,)).fetchone()
            if row:
                res = dict(row)
                res["metrics"] = json.loads(res["metrics"])
                return res
            return None
        finally:
            conn.close()
