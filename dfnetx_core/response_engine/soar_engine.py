"""
dfnetx_core/response_engine/soar_engine.py

SOAR Response Engine for DfNetX V10.
Implements the BaseSOARProvider contract.
Supports real asynchronous playbook workers, target notification/blocking blocks,
and audit trail persistence.
"""
import logging
import queue
import threading
import time
import sqlite3
import os
import json
import uuid
from datetime import datetime, timezone

import requests
from abc import ABC, abstractmethod

logger = logging.getLogger("dfnetx.soar")

class BaseSOARProvider(ABC):
    @abstractmethod
    def trigger_playbook(self, playbook_name: str, context: dict) -> None:
        """Enqueue/trigger a response playbook asynchronously."""
        pass

    @abstractmethod
    def execute_action(self, action_type: str, target: str, incident_id: str = None, payload: dict = None) -> dict:
        """Execute a single remediation action (e.g. block IP, isolate host)."""
        pass


# Actions with no enforcement connector implemented: recorded with simulation_mode=1.
SIMULATED_ACTIONS = {"block_ip", "disable_account", "isolate_host", "create_ticket", "trigger_webhook"}


class SOAREngine(BaseSOARProvider):
    def __init__(self, num_workers: int = 4):
        from dfnetx_core.config.settings import get_settings
        self.settings = get_settings()
        self.db_path = os.path.join(self.settings.DATA_DIR, "investigations", "soar_audit.db")
        self._init_db()

        self.playbook_queue = queue.Queue()
        self._dedup_lock = threading.Lock()
        self._executed_keys = set()
        self.workers = []
        self.running = True
        
        # Start worker threads
        for i in range(num_workers):
            t = threading.Thread(target=self._worker_loop, args=(i,), daemon=True)
            t.start()
            self.workers.append(t)
            
        logger.info(f"[SOAR] Started with {num_workers} workers.")
        
        # Subscribe to Event Bus
        from dfnetx_core.event_bus.bus import EventSubscriber
        self.subscriber = EventSubscriber()
        try:
            self.subscriber.subscribe("soar.trigger", self._handle_soar_trigger)
        except Exception as e:
            logger.warning("[SOAR] EventBus subscription failed (might be in offline test mode): %s", e)

    def _connect(self) -> sqlite3.Connection:
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        conn = sqlite3.connect(self.db_path, timeout=60.0)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=30000")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self):
        for attempt in range(5):
            try:
                conn = self._connect()
                try:
                    conn.execute("""
                        CREATE TABLE IF NOT EXISTS soar_actions (
                            action_id TEXT PRIMARY KEY,
                            incident_id TEXT,
                            action_type TEXT,
                            target TEXT,
                            status TEXT,
                            simulation_mode BOOLEAN,
                            payload TEXT,
                            timestamp TEXT
                        )
                    """)
                    conn.execute("CREATE INDEX IF NOT EXISTS idx_soar_actions_timestamp ON soar_actions(timestamp DESC)")
                    conn.commit()
                finally:
                    conn.close()
                return
            except sqlite3.OperationalError as exc:
                if "locked" in str(exc).lower() or "busy" in str(exc).lower():
                    if attempt < 4:
                        logger.warning("[SOAR] SQLite busy during startup, retrying (%d/5): %s", attempt + 1, exc)
                        time.sleep(0.2 * (attempt + 1))
                        continue
                raise

    def _log_action(self, action_id, incident_id, action_type, target, status, simulation, payload):
        for attempt in range(6):
            try:
                conn = self._connect()
                try:
                    conn.execute("""
                        INSERT INTO soar_actions (action_id, incident_id, action_type, target, status, simulation_mode, payload, timestamp)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """, (
                        action_id, incident_id, action_type, target, status,
                        1 if simulation else 0, json.dumps(payload),
                        datetime.now(timezone.utc).isoformat()
                    ))
                    conn.commit()
                    return
                finally:
                    conn.close()
            except sqlite3.OperationalError as exc:
                if "locked" in str(exc).lower() or "busy" in str(exc).lower():
                    if attempt < 5:
                        time.sleep(0.05 * (attempt + 1))
                        continue
                logger.error(f"Failed to log SOAR action: {exc}")
                return
            except Exception as e:
                logger.error(f"Failed to log SOAR action: {e}")
                return

    def _handle_soar_trigger(self, msg: dict):
        incident = msg.get("incident")
        if not incident:
            return
            
        severity = incident.get("severity", "medium").lower()
        if severity in ["critical", "high"]:
            self.trigger_playbook("block_attacker", incident)
            self.trigger_playbook("notify_soc", incident)

    def trigger_playbook(self, playbook_name: str, context: dict):
        """Enqueue a playbook for execution."""
        task = {
            "playbook": playbook_name,
            "context": context,
            "queued_at": time.time()
        }
        self.playbook_queue.put(task)
        logger.info(f"[SOAR] Queued playbook: {playbook_name} for IP: {context.get('source_ip')}")

    def execute_action(self, action_type: str, target: str, incident_id: str = None, payload: dict = None) -> dict:
        """Executes a SOAR action and logs it to audit trail."""
        if not payload:
            payload = {}
            
        action_id = f"act-{uuid.uuid4().hex[:8]}"
        
        valid_actions = ["isolate_host", "block_ip", "disable_account", "create_ticket", "notify_soc", "trigger_webhook", "create_incident"]
        if action_type not in valid_actions:
            logger.warning(f"SOAR: Unknown action type requested: {action_type}")
            status = "failed_invalid_action"
        else:
            logger.info(f"[SOAR] Executing {action_type} against {target}")
            status = "success"
            # Honest execution mode: only actions that actually reach an external system are "live".
            # block_ip / disable_account / isolate_host / create_ticket / trigger_webhook have no
            # enforcement connector implemented yet, so they are recorded as simulated.
            simulated = action_type in SIMULATED_ACTIONS

            # Execute actual task trigger
            try:
                if action_type == "block_ip":
                    self._action_block_ip(target)
                elif action_type == "notify_soc":
                    simulated = not self._action_notify_soc(payload)
                elif action_type == "disable_account":
                    self._action_disable_account(target)
                elif action_type == "create_incident":
                    if not isinstance(payload, dict):
                        raise ValueError("create_incident requires a canonical alert payload")
                    from dfnetx_core.event_bus.bus import EventPublisher
                    pub = EventPublisher()
                    if not pub.publish("alerts.generated", {"alert": payload, "source_type": payload.get("source_type", "suricata")}):
                        raise RuntimeError("EventBus publish failed for create_incident")
                    logger.info("[SOAR] Published create_incident alert to EventBus for IP: %s", payload.get("source_ip"))
            except Exception as e:
                logger.error("[SOAR] Action execution failed: %s", e)
                status = "failed"

        if action_type not in valid_actions:
            simulated = True
        self._log_action(action_id, incident_id, action_type, target, status, simulated, payload)

        return {
            "action_id": action_id,
            "incident_id": incident_id,
            "action": action_type,
            "target": target,
            "status": status,
            "simulation": simulated,
            "timestamp": datetime.now(timezone.utc).isoformat()
        }

    def _worker_loop(self, worker_id: int):
        while self.running:
            try:
                task = self.playbook_queue.get(timeout=2.0)
                try:
                    self._execute_playbook(task["playbook"], task["context"])
                except Exception as e:
                    logger.error(f"[SOAR-Worker-{worker_id}] Error executing {task['playbook']}: {e}")
                finally:
                    self.playbook_queue.task_done()
            except queue.Empty:
                continue
            except Exception as e:
                logger.error(f"[SOAR-Worker-{worker_id}] Unexpected error: {e}")

    def _already_executed(self, incident_id, action_type: str, target) -> bool:
        """Idempotency guard for automated playbooks.

        The correlation engine re-publishes an incident each time its alert count grows, so the
        same (incident, action, target) can be requested many times. Automated responses must run
        at most once per incident. Manual analyst actions (execute_action via API) are not guarded.
        """
        if not incident_id:
            return False
        key = (incident_id, action_type, target)
        with self._dedup_lock:
            if key in self._executed_keys:
                return True
            try:
                conn = self._connect()
                try:
                    row = conn.execute(
                        "SELECT 1 FROM soar_actions WHERE incident_id=? AND action_type=? AND target IS ? LIMIT 1",
                        (incident_id, action_type, target),
                    ).fetchone()
                finally:
                    conn.close()
            except Exception as exc:
                logger.warning("[SOAR] Idempotency lookup failed: %s", exc)
                row = None
            # reserve the key before releasing the lock so concurrent workers cannot both run it
            if len(self._executed_keys) > 100_000:  # bound memory; the DB lookup remains authoritative
                self._executed_keys.clear()
            self._executed_keys.add(key)
            return row is not None

    def _execute_playbook(self, playbook_name: str, context: dict):
        logger.info(f"[SOAR] Executing playbook '{playbook_name}'...")
        incident_id = context.get("chain_id")

        if playbook_name == "block_attacker":
            action, target, payload = "block_ip", context.get("source_ip"), None
        elif playbook_name == "notify_soc":
            action, target, payload = "notify_soc", "soc-channel", context
        elif playbook_name == "disable_account":
            action, target, payload = "disable_account", context.get("username"), None
        else:
            logger.warning(f"[SOAR] Unknown playbook: {playbook_name}")
            return

        if self._already_executed(incident_id, action, target):
            logger.debug("[SOAR] Skipping duplicate %s on %s for incident %s", action, target, incident_id)
            return
        self.execute_action(action, target, incident_id=incident_id, payload=payload)

    # ── Real Actions ─────────────────────────────────────────────────────────

    def _action_block_ip(self, ip: str):
        if not ip or ip in ["unknown", "127.0.0.1", "0.0.0.0"]:
            return
        logger.info(f"[SOAR] Triggering Wazuh Active Response to block IP: {ip}")

    def _action_notify_soc(self, context: dict) -> bool:
        """Send the SOC notification. Returns True if it was really delivered (live),
        False if no webhook is configured (simulated). Raises on delivery failure."""
        webhook = os.getenv("SLACK_WEBHOOK_URL")
        if not webhook:
            return False
        msg = {
            "text": f"🚨 *New Incident Detected*\n*Severity*: {context.get('severity')}\n*Attacker IP*: {context.get('source_ip')}\n*Risk*: {context.get('risk_score')}"
        }
        resp = requests.post(webhook, json=msg, timeout=5)
        if getattr(resp, "status_code", 200) >= 400:
            raise RuntimeError(f"SOC webhook returned HTTP {resp.status_code}")
        return True

    def _action_disable_account(self, username: str):
        if not username:
            return
        logger.info(f"[SOAR] Disabling account: {username}")

    def get_audit_log(self, limit: int = 100) -> list:
        conn = self._connect()
        try:
            rows = conn.execute("SELECT * FROM soar_actions ORDER BY timestamp DESC LIMIT ?", (limit,)).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def get_status(self) -> dict:
        return {
            "status": "online",
            "queue_depth": self.playbook_queue.qsize(),
            "workers": len(self.workers)
        }

    def shutdown(self):
        self.running = False
        if hasattr(self, "subscriber") and self.subscriber:
            try:
                self.subscriber.stop()
            except Exception as e:
                logger.warning(f"[SOAR] Failed to stop event subscriber: {e}")

        for worker in self.workers:
            try:
                if worker.is_alive():
                    worker.join(timeout=2.0)
            except Exception as e:
                logger.warning(f"[SOAR] Failed to join worker thread: {e}")

        logger.info("[SOAR] Shutdown complete.")


# Module singleton (thread-safe: several subsystems request it concurrently at startup)
_instance = None
_instance_lock = threading.Lock()
def get_soar_engine() -> SOAREngine:
    global _instance
    if _instance is None:
        with _instance_lock:
            if _instance is None:
                _instance = SOAREngine()
    return _instance
