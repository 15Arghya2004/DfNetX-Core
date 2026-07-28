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

            # Column migrations to safely extend the table
            cols = {
                "dataset_id": "TEXT",
                "training_duration_s": "REAL",
                "training_samples": "INTEGER",
                "deployment_state": "TEXT NOT NULL DEFAULT 'candidate'",
                "promoted_at": "TEXT",
                "retired_at": "TEXT",
                "promoted_by": "TEXT",
                "rollback_target": "TEXT",
                "dependencies": "TEXT",
                "class_weights": "TEXT",
                "notes": "TEXT"
            }
            for col_name, col_type in cols.items():
                try:
                    conn.execute(f"ALTER TABLE model_registry ADD COLUMN {col_name} {col_type}")
                    conn.commit()
                except sqlite3.OperationalError:
                    # Column already exists
                    pass

            # Create audits and approvals tables
            conn.execute("""
                CREATE TABLE IF NOT EXISTS model_evaluation_runs (
                    run_id                INTEGER PRIMARY KEY AUTOINCREMENT,
                    model_version         TEXT NOT NULL,
                    evaluated_at          TEXT NOT NULL,
                    dataset_id            TEXT,
                    evaluation_type       TEXT NOT NULL,
                    sample_count          INTEGER,
                    metrics_blob          TEXT NOT NULL
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS model_approvals (
                    approval_id           INTEGER PRIMARY KEY AUTOINCREMENT,
                    model_version         TEXT NOT NULL,
                    requested_at          TEXT NOT NULL,
                    approved_at           TEXT,
                    approved_by           TEXT,
                    approval_status       TEXT NOT NULL,
                    rejection_reason      TEXT,
                    gates_passed          TEXT,
                    gates_failed          TEXT
                )
            """)
            conn.commit()
        finally:
            conn.close()

    def register_model(
        self,
        version: str,
        algorithm: str,
        feature_schema_ver: str,
        metrics: dict,
        checkpoint_path: str,
        dataset_id: str = "ds-bootstrap",
        training_duration_s: float = 0.0,
        training_samples: int = 100,
        deployment_state: str = "candidate",
        dependencies: dict = None,
        class_weights: dict = None,
        notes: str = None
    ):
        conn = self._connect()
        try:
            conn.execute("""
                INSERT OR REPLACE INTO model_registry
                    (version, algorithm, trained_at, feature_schema_ver, metrics, checkpoint_path, active,
                     dataset_id, training_duration_s, training_samples, deployment_state, dependencies, class_weights, notes)
                VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?)
            """, (
                version,
                algorithm,
                datetime.now(timezone.utc).isoformat(),
                feature_schema_ver,
                json.dumps(metrics),
                checkpoint_path,
                dataset_id,
                training_duration_s,
                training_samples,
                deployment_state,
                json.dumps(dependencies or {}),
                json.dumps(class_weights or {}),
                notes
            ))
            conn.commit()
            logger.info(f"[Registry] Registered model version {version} in state: {deployment_state}")
        finally:
            conn.close()

    def set_active(self, version: str, promoted_by: str = "auto"):
        conn = self._connect()
        try:
            # Get current active version to mark as rollback target
            prev_row = conn.execute("SELECT version FROM model_registry WHERE active = 1").fetchone()
            prev_version = prev_row["version"] if prev_row else None

            # Reset active flags
            conn.execute("UPDATE model_registry SET active = 0, deployment_state = 'retired', retired_at = ? WHERE active = 1",
                         (datetime.now(timezone.utc).isoformat(),))
            
            # Promote new champion
            conn.execute("""
                UPDATE model_registry 
                SET active = 1, deployment_state = 'active', promoted_at = ?, promoted_by = ?, rollback_target = ? 
                WHERE version = ?
            """, (
                datetime.now(timezone.utc).isoformat(),
                promoted_by,
                prev_version,
                version
            ))
            conn.commit()
            logger.info(f"[Registry] Model version {version} is now set as active (Champion).")
        finally:
            conn.close()

    def set_deployment_state(self, version: str, state: str):
        conn = self._connect()
        try:
            conn.execute("UPDATE model_registry SET deployment_state = ? WHERE version = ?", (state, version))
            conn.commit()
            logger.info(f"[Registry] Model version {version} deployment state set to {state}.")
        finally:
            conn.close()

    def get_active(self) -> dict:
        conn = self._connect()
        try:
            row = conn.execute("SELECT * FROM model_registry WHERE active = 1").fetchone()
            if row:
                res = dict(row)
                res["metrics"] = json.loads(res["metrics"])
                res["dependencies"] = json.loads(res["dependencies"]) if res.get("dependencies") else {}
                res["class_weights"] = json.loads(res["class_weights"]) if res.get("class_weights") else {}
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
                d["dependencies"] = json.loads(d["dependencies"]) if d.get("dependencies") else {}
                d["class_weights"] = json.loads(d["class_weights"]) if d.get("class_weights") else {}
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
                res["dependencies"] = json.loads(res["dependencies"]) if res.get("dependencies") else {}
                res["class_weights"] = json.loads(res["class_weights"]) if res.get("class_weights") else {}
                return res
            return None
        finally:
            conn.close()

    def log_evaluation_run(self, version: str, eval_type: str, dataset_id: str, sample_count: int, metrics_blob: dict):
        conn = self._connect()
        try:
            conn.execute("""
                INSERT INTO model_evaluation_runs (model_version, evaluated_at, dataset_id, evaluation_type, sample_count, metrics_blob)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                version,
                datetime.now(timezone.utc).isoformat(),
                dataset_id,
                eval_type,
                sample_count,
                json.dumps(metrics_blob)
            ))
            conn.commit()
            logger.info(f"[Registry] Logged {eval_type} evaluation for model {version}")
        finally:
            conn.close()

    def log_approval(self, version: str, status: str, approved_by: str, gates_passed: list, gates_failed: list, rejection_reason: str = None):
        conn = self._connect()
        try:
            conn.execute("""
                INSERT INTO model_approvals (model_version, requested_at, approved_at, approved_by, approval_status, rejection_reason, gates_passed, gates_failed)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                version,
                datetime.now(timezone.utc).isoformat(),
                datetime.now(timezone.utc).isoformat() if status in ("approved", "rejected") else None,
                approved_by,
                status,
                rejection_reason,
                json.dumps(gates_passed),
                json.dumps(gates_failed)
            ))
            conn.commit()
            logger.info(f"[Registry] Logged approval status: {status} for model {version}")
        finally:
            conn.close()
