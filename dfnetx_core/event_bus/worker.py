"""
dfnetx_core/event_bus/worker.py

Asynchronous Event Bus Queue Worker for DfNetX V10.
Implements worker lifecycle states, retry policies, and DLQ routing.
"""
import logging
import threading
import time
from typing import Optional
from dfnetx_core.event_bus.queue import get_event_queue
from dfnetx_core.config.settings import get_settings
from dfnetx_core.storage.event_store import get_event_store

logger = logging.getLogger("dfnetx.event_bus.worker")

# Worker Lifecycle States
STARTING = "STARTING"
RUNNING = "RUNNING"
PAUSED = "PAUSED"
DRAINING = "DRAINING"
STOPPED = "STOPPED"
FAILED = "FAILED"

class IngestionWorker:
    def __init__(self, threat_engine):
        settings = get_settings()
        self.threat_engine = threat_engine
        self.queue = get_event_queue()
        
        # Configurations
        self.retry_limit = settings.RETRY_COUNT
        self.dlq_enabled = settings.DLQ_ENABLED
        self.workers_count = settings.QUEUE_WORKERS
        self.ack_timeout = settings.ACK_TIMEOUT
        self.visibility_timeout = settings.VISIBILITY_TIMEOUT
        
        # Internal states
        self.status = STOPPED
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        if self.status in (STARTING, RUNNING):
            return
        self.status = STARTING
        self._thread = threading.Thread(target=self._run_loop, daemon=True, name="ingest-worker")
        self._thread.start()
        logger.info("[IngestionWorker] Async consumer thread started in state: STARTING")

    def stop(self) -> None:
        if self.status in (DRAINING, STOPPED):
            return
        self.status = DRAINING
        logger.info("[IngestionWorker] Entering DRAINING state to process buffered messages.")
        if self._thread:
            self._thread.join(timeout=3.0)
        self.status = STOPPED
        logger.info("[IngestionWorker] Queue worker changed status to: STOPPED")

    def pause(self) -> None:
        if self.status == RUNNING:
            self.status = PAUSED
            logger.info("[IngestionWorker] Queue worker status set to: PAUSED")

    def resume(self) -> None:
        if self.status == PAUSED:
            self.status = RUNNING
            logger.info("[IngestionWorker] Queue worker status set to: RUNNING")

    def _run_loop(self) -> None:
        from dfnetx_core.event_bus.bus import EventPublisher
        db = get_event_store()
        pub = EventPublisher()

        self.status = RUNNING
        logger.info("[IngestionWorker] Queue worker status changed to: RUNNING")

        while self.status in (RUNNING, PAUSED, DRAINING):
            if self.status == PAUSED:
                time.sleep(0.5)
                continue

            try:
                msg = self.queue.pop(timeout=0.5)
                if msg is None:
                    if self.status == DRAINING:
                        # Queue is empty, exit loop
                        break
                    continue

                event_id = msg.get("event_id") or msg.get("_msg_id") or "unknown"
                connector = (
                    msg.get("connector")
                    or msg.get("source_type")
                    or (msg.get("source") if isinstance(msg.get("source"), str) else None)
                    or "generic"
                )

                try:
                    # Pass event through the full threat engine pipeline
                    alerts = self.threat_engine.process_scef_event(msg)

                    # Process alerts generated
                    for alert in alerts:
                        source_type = (
                            msg.get("source_type")
                            or msg.get("connector")
                        )
                        if not source_type:
                            if "rule" in msg and isinstance(msg.get("rule"), dict):
                                source_type = "wazuh"
                            elif "event_type" in msg and ("src_ip" in msg or "source" in msg):
                                source_type = "suricata"
                            else:
                                source_type = "generic"

                        if db:
                            db.store_alert(alert, source_type=source_type)

                        if not alert.get("_suppressed"):
                            pub.publish(
                                "alerts.generated",
                                {
                                    "alert": alert,
                                    "source_type": source_type
                                }
                            )

                    # Asset discovery and raw event timeline logging
                    if db:
                        src_source = msg.get("source")
                        src_agent = msg.get("agent")
                        
                        src_ip = (
                            msg.get("src_ip")
                            or (src_source.get("ip") if isinstance(src_source, dict) else None)
                            or (src_agent.get("ip") if isinstance(src_agent, dict) else None)
                        )

                        if src_ip:
                            db.store_asset(src_ip)

                        db.store_timeline_event(
                            event_type="raw_event",
                            ref_id=msg.get("event_hash") or event_id,
                            description=f"Ingested event from {msg.get('source_type') or msg.get('source', 'unknown')}",
                            source_ip=src_ip,
                            severity=msg.get("severity", "informational")
                        )

                    # Acknowledge completion of message
                    self.queue.acknowledge(event_id)

                except Exception as eval_err:
                    logger.warning("[IngestionWorker] Processing failed on event %s: %s", event_id, eval_err)
                    
                    # Retry logic implementation
                    retries = msg.get("_retry_count", 0) + 1
                    msg["_retry_count"] = retries

                    if retries <= self.retry_limit:
                        logger.info("[IngestionWorker] Retrying event %s (attempt %d/%d)", event_id, retries, self.retry_limit)
                        # Push back into the queue for a retry after a short delay (visibility timeout simulation)
                        time.sleep(0.1)
                        try:
                            self.queue.push(msg)
                        except Exception as q_err:
                            logger.error("[IngestionWorker] Failed to push retry event back to queue: %s", q_err)
                    else:
                        # Retries exhausted -> route to DLQ
                        logger.error("[IngestionWorker] Retries exhausted for event %s. Routing to DLQ.", event_id)
                        if self.dlq_enabled and db:
                            db.store_dlq_event(
                                event_id=event_id,
                                connector=connector,
                                error_details=str(eval_err),
                                raw_payload=msg
                            )

            except Exception as e:
                logger.error("[IngestionWorker] Error processing queued event: %s", e)
                self.status = FAILED
                break

        if self.status != FAILED:
            self.status = STOPPED

_worker_instance: Optional[IngestionWorker] = None
_worker_lock = threading.Lock()

def start_ingestion_worker(threat_engine) -> IngestionWorker:
    global _worker_instance
    if _worker_instance is None:
        with _worker_lock:
            if _worker_instance is None:
                _worker_instance = IngestionWorker(threat_engine)
                _worker_instance.start()
    return _worker_instance

def stop_ingestion_worker() -> None:
    global _worker_instance
    if _worker_instance is not None:
        _worker_instance.stop()
        _worker_instance = None
