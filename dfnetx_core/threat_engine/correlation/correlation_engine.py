"""
dfnetx_core/threat_engine/correlation/correlation_engine.py

Cross-Source Correlation Engine for DfNetX V10.
Supports multi-dimensional correlation keys (IP, hostname, username, process hash),
persisting states in EventStore, and restoring correlation buckets on startup.
"""
import logging
import threading
import time
import json
import uuid
import os
from collections import defaultdict
from datetime import datetime, timezone, timedelta
from typing import Dict, List, Optional
from dfnetx_core.storage.event_store import get_event_store

logger = logging.getLogger("dfnetx.correlation")

CORRELATION_WINDOW_SECONDS = 300  # 5 minutes
MIN_SOURCES_FOR_CORRELATION = 2

class CorrelationBucket:
    """Holds alerts grouped by a dimensional correlation key."""
    def __init__(self, key_type: str, key_value: str):
        self.key_type = key_type
        self.key_value = key_value
        self.chain_id = f"CHN-{uuid.uuid4().hex[:8].upper()}"
        self.alerts: List[dict] = []
        self.sources_seen: set = set()
        self.max_risk: float = 0.0
        self.first_seen: str = datetime.now(timezone.utc).isoformat()
        self.last_seen: str = self.first_seen
        self.stage: str = "Initial"
        self.lock = threading.RLock()

    def add_alert(self, alert: dict, source_type: str):
        with self.lock:
            self.alerts.append({**alert, "_source_type": source_type})
            self.sources_seen.add(source_type)
            self.max_risk = max(self.max_risk, float(alert.get("risk_score", 0)))
            self.last_seen = datetime.now(timezone.utc).isoformat()
            
            # Map stages based on alert metadata or rule categories
            cat = alert.get("threat_category", "").lower()
            if "privilege" in cat or "escalation" in cat:
                self.stage = "Privilege Escalation"
            elif "execution" in cat or "shell" in cat:
                self.stage = "Execution"
            elif "exfiltration" in cat:
                self.stage = "Exfiltration"
            elif self.stage == "Initial" and len(self.alerts) > 1:
                self.stage = "Lateral Movement"

    def is_correlated(self) -> bool:
        with self.lock:
            return len(self.sources_seen) >= MIN_SOURCES_FOR_CORRELATION or len(self.alerts) >= 3

    def is_expired(self) -> bool:
        try:
            last = datetime.fromisoformat(self.last_seen.replace("Z", "+00:00"))
            age = (datetime.now(timezone.utc) - last).total_seconds()
            return age > CORRELATION_WINDOW_SECONDS
        except Exception:
            return True

    def build_incident(self) -> dict:
        with self.lock:
            severities = [a.get("severity", "low") for a in self.alerts]
            sev_rank = {"critical": 5, "high": 4, "medium": 3, "low": 2, "informational": 1}
            top_sev = max(severities, key=lambda s: sev_rank.get(s, 0), default="medium")
            rule_names = list({a.get("rule_name", "Unknown") for a in self.alerts})
            
            evidence = []
            for a in self.alerts:
                evidence.append({
                    "alert_id": a.get("alert_id", "unknown"),
                    "rule_name": a.get("rule_name", "unknown"),
                    "source": a.get("_source_type", "unknown"),
                    "risk_score": a.get("risk_score", 0),
                    "timestamp": a.get("timestamp") or a.get("created_at")
                })
            
            from dfnetx_core.threat_engine.correlation.decision_exporter import CorrelationDecisionExporter
            exporter = CorrelationDecisionExporter()
            decision_tree = exporter.export_decision_tree(
                key_type=self.key_type,
                key_value=self.key_value,
                chain_id=self.chain_id,
                alerts=self.alerts,
                sources_seen=self.sources_seen,
                max_risk=self.max_risk,
                stage=self.stage
            )

            # Preserve origin metadata from alerts
            origins = list({
                a.get("generic_origin") or a.get("origin")
                for a in self.alerts if a.get("generic_origin") or a.get("origin")
            })

            return {
                "incident_type": "correlated",
                "chain_id": self.chain_id,
                "correlation_key": f"{self.key_type}:{self.key_value}",
                "source_ip": self.alerts[0].get("source_ip", "unknown") if self.alerts else "unknown",
                "severity": top_sev,
                "risk_score": round(self.max_risk, 1),
                "sources": sorted(list(self.sources_seen)),
                "generic_origins": origins,
                "alert_count": len(self.alerts),
                "rule_names": rule_names,
                "first_seen": self.first_seen,
                "last_seen": self.last_seen,
                "stage": self.stage,
                "alerts": self.alerts,
                "supporting_evidence": evidence,
                "decision_tree": decision_tree,
                "evidence_node_id": f"node-inc-{self.chain_id}",
                "correlated_at": datetime.now(timezone.utc).isoformat(),
            }

class CorrelationEngine:
    def __init__(self):
        # Buckets keyed by: f"{key_type}:{key_value}"
        self._buckets: Dict[str, CorrelationBucket] = {}
        self._bucket_lock = threading.Lock()
        self._correlated_incidents: List[dict] = []
        self._max_stored_incidents = 500

        # Configuration environment switch
        self.persist_enabled = os.getenv("CORRELATION_STATE", "db").lower() != "memory"

        # Initialize from database if enabled
        if self.persist_enabled:
            self._load_active_chains_from_db()

        self._cleanup_thread = threading.Thread(
            target=self._cleanup_loop, daemon=True, name="correlation-cleanup"
        )
        self._cleanup_thread.start()
        logger.info("[CorrelationEngine] Started (window=%ds, persist=%s)", CORRELATION_WINDOW_SECONDS, self.persist_enabled)

    def _load_active_chains_from_db(self):
        """Loads non-expired correlation chains from the storage database on startup."""
        db = get_event_store()
        if not db:
            return
        
        chains = db.get_active_correlation_chains()
        loaded_count = 0
        with self._bucket_lock:
            for chain in chains:
                try:
                    payload = chain.get("payload")
                    if not payload:
                        continue
                    
                    # Parse correlation key
                    corr_key = payload.get("correlation_key")
                    if not corr_key or ":" not in corr_key:
                        continue
                    
                    key_type, key_value = corr_key.split(":", 1)
                    bucket = CorrelationBucket(key_type, key_value)
                    bucket.chain_id = payload.get("chain_id", bucket.chain_id)
                    bucket.alerts = payload.get("alerts", [])
                    bucket.sources_seen = set(payload.get("sources", []))
                    bucket.max_risk = payload.get("risk_score", 0.0)
                    bucket.first_seen = payload.get("first_seen", bucket.first_seen)
                    bucket.last_seen = payload.get("last_seen", bucket.last_seen)
                    bucket.stage = payload.get("stage", bucket.stage)

                    # Check expiration
                    if not bucket.is_expired():
                        self._buckets[corr_key] = bucket
                        loaded_count += 1
                except Exception as e:
                    logger.warning("[CorrelationEngine] Failed to load correlation chain: %s", e)
        if loaded_count > 0:
            logger.info("[CorrelationEngine] Loaded %d active correlation chains from store.", loaded_count)

    def ingest_alert(self, alert: dict, source_type: str = "suricata"):
        """Feeds an alert into the correlation engine and resolves dynamic keys."""
        # Find potential correlation keys
        keys = []
        
        # 1. Source IP
        src_ip = alert.get("source_ip") or alert.get("src_ip")
        if src_ip and src_ip not in ("unknown", "", "127.0.0.1", "0.0.0.0"):
            keys.append(("ip", src_ip))
            
        # 2. Hostname
        host = alert.get("affected_host") or alert.get("hostname")
        if host and host not in ("unknown", "", "localhost"):
            keys.append(("host", host))
            
        # 3. User Name
        user = alert.get("username") or alert.get("user")
        if user and user not in ("unknown", "", "N/A", "unassigned"):
            keys.append(("user", user))

        # 4. Process hash
        p_hash = alert.get("hash_sha256") or alert.get("hash_md5")
        if p_hash and len(p_hash) >= 32:
            keys.append(("hash", p_hash))
            
        # 5. MITRE Technique
        technique = alert.get("mitre_technique") or alert.get("technique_id")
        if technique and technique.startswith("T"):
            keys.append(("mitre", technique))
            
        # 6. Process Name
        process = alert.get("process_name")
        if process and process not in ("unknown", "", "system", "svchost.exe"):
            keys.append(("process", process))
            
        # 7. Destination IP (Network)
        dest_ip = alert.get("destination_ip") or alert.get("dest_ip")
        if dest_ip and dest_ip not in ("unknown", "", "127.0.0.1", "0.0.0.0"):
            keys.append(("dest_ip", dest_ip))

        if not keys:
            return

        db = get_event_store()

        with self._bucket_lock:
            for key_type, key_value in keys:
                bucket_key = f"{key_type}:{key_value}"
                if bucket_key not in self._buckets:
                    self._buckets[bucket_key] = CorrelationBucket(key_type, key_value)
                
                bucket = self._buckets[bucket_key]
                bucket.add_alert(alert, source_type)

                # Persist active correlation chain to the Correlation Store
                if self.persist_enabled and db:
                    incident_data = bucket.build_incident()
                    db.store_correlation_chain(
                        chain_id=bucket.chain_id,
                        source_ip=incident_data["source_ip"],
                        risk_score=incident_data["risk_score"],
                        alert_count=incident_data["alert_count"],
                        stage=incident_data["stage"],
                        payload=incident_data
                    )

                # Trigger incident promotion if threshold met
                if bucket.is_correlated():
                    self._emit_incident(bucket, bucket_key)

    def _emit_incident(self, bucket: CorrelationBucket, bucket_key: str):
        incident = bucket.build_incident()

        # Deduplicate
        for existing in self._correlated_incidents[-20:]:
            if (
                existing.get("correlation_key") == bucket_key
                and existing.get("alert_count") == incident.get("alert_count")
            ):
                return

        self._correlated_incidents.append(incident)
        if len(self._correlated_incidents) > self._max_stored_incidents:
            self._correlated_incidents = self._correlated_incidents[-self._max_stored_incidents:]

        logger.info(
            "[CorrelationEngine] Correlated incident: %s | sources=%s | risk=%.1f | alerts=%d",
            bucket_key, incident["sources"], incident["risk_score"], incident["alert_count"]
        )
        
        # Log incident creation to the event store
        db = get_event_store()
        if db:
            db.store_incident(incident)
            db.store_audit_log(
                module="correlation",
                event="incident_promoted",
                status="success",
                message=f"Incident promoted for key {bucket_key} with {incident['alert_count']} alerts"
            )

        from dfnetx_core.event_bus.bus import EventPublisher
        EventPublisher().publish("incidents.correlated", {"incident": incident})

    def _cleanup_loop(self):
        while True:
            try:
                time.sleep(60)
                with self._bucket_lock:
                    expired = [k for k, b in self._buckets.items() if b.is_expired()]
                    for k in expired:
                        del self._buckets[k]
                if expired:
                    logger.debug("[CorrelationEngine] Evicted %d expired buckets", len(expired))
            except Exception as e:
                logger.warning("[CorrelationEngine] Cleanup error: %s", e)

    def get_correlated_incidents(self, limit: int = 100) -> List[dict]:
        return list(reversed(self._correlated_incidents[-limit:]))

    def get_active_buckets(self) -> List[dict]:
        with self._bucket_lock:
            result = []
            for k, bucket in self._buckets.items():
                if not bucket.is_expired():
                    with bucket.lock:
                        result.append({
                            "source_ip":    bucket.alerts[0].get("source_ip", "unknown") if bucket.alerts else "unknown",
                            "sources":      sorted(list(bucket.sources_seen)),
                            "alert_count":  len(bucket.alerts),
                            "max_risk":     bucket.max_risk,
                            "first_seen":   bucket.first_seen,
                            "last_seen":    bucket.last_seen,
                            "correlated":   bucket.is_correlated(),
                            "stage":        bucket.stage,
                            "correlation_key": k
                        })
            return sorted(result, key=lambda x: x["max_risk"], reverse=True)

    def get_status(self) -> dict:
        return {
            "status":               "healthy",
            "active_buckets":       len(self._buckets),
            "correlated_incidents": len(self._correlated_incidents),
            "window_seconds":       CORRELATION_WINDOW_SECONDS,
        }

_correlation_instance: Optional[CorrelationEngine] = None
_corr_lock = threading.Lock()

def get_correlation_engine() -> CorrelationEngine:
    global _correlation_instance
    if _correlation_instance is None:
        with _corr_lock:
            if _correlation_instance is None:
                _correlation_instance = CorrelationEngine()
    return _correlation_instance
