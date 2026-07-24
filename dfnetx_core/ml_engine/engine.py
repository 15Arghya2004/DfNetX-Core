"""
dfnetx_core/ml_engine/engine.py
ML Engine Orchestrator class. Subscribed to live incident flows, updates stores, and schedules learning.
"""
import logging
from datetime import datetime, timezone
from dfnetx_core.normalization.schema import CanonicalEvent
from dfnetx_core.ml_engine.model_manager import ModelManager
from dfnetx_core.ml_engine.model_registry import ModelRegistry
from dfnetx_core.ml_engine.model_checkpoint import ModelCheckpointManager
from dfnetx_core.ml_engine.feature_store import FeatureStore
from dfnetx_core.ml_engine.inference import MLInferenceEngine
from dfnetx_core.ml_engine.feedback import MLFeedbackReceiver
from dfnetx_core.ml_engine.online_learning import start_learning_worker
from dfnetx_core.ml_engine.threat_classifier import OnlineThreatClassifier
from dfnetx_core.ml_engine.risk_scorer import OnlineRiskScorer
from dfnetx_core.ml_engine.anomaly_detector import OnlineAnomalyDetector
from dfnetx_core.ml_engine.attack_predictor import OnlineAttackPredictor
from dfnetx_core.ml_engine.versioning import ModelVersion

logger = logging.getLogger("dfnetx.ml.engine")

class MLEngine:
    _instance = None

    def __new__(cls, *args, **kwargs):
        if not cls._instance:
            cls._instance = super(MLEngine, cls).__new__(cls, *args, **kwargs)
            cls._instance._initialized = False
        return cls._instance

    def __init__(self):
        if self._initialized:
            return
        self.manager = ModelManager()
        self.registry = ModelRegistry()
        self.feature_store = FeatureStore()
        self.feedback_receiver = MLFeedbackReceiver()
        
        start_learning_worker()
        self._bootstrap_if_empty()
        
        self.inference_engine = MLInferenceEngine()
        self._initialized = True
        logger.info("[MLEngine] Core ML Engine initialized successfully.")

    def _bootstrap_if_empty(self):
        if not self.registry.get_active():
            logger.info("[MLEngine] Registry empty. Bootstrapping default model version v1.0.0...")
            num_features = 26
            
            state = {
                "version": "v1.0.0",
                "threat_classifier": OnlineThreatClassifier(num_features),
                "risk_scorer": OnlineRiskScorer(num_features),
                "anomaly_detector": OnlineAnomalyDetector(),
                "attack_predictor": OnlineAttackPredictor()
            }
            
            state["risk_scorer"].weights[0] = 40.0
            state["risk_scorer"].weights[7] = 20.0
            state["risk_scorer"].weights[10] = 30.0

            ver = "v1.0.0"
            schema_ver = ModelVersion.calculate_schema_hash(state["risk_scorer"].weights.tolist())
            filepath = ModelCheckpointManager.save_checkpoint(ver, state)
            
            self.registry.register_model(
                version=ver,
                algorithm="Online Logistic & Ridge SGD",
                feature_schema_ver=schema_ver,
                metrics={"accuracy": 1.0, "risk_rmse": 0.0},
                checkpoint_path=filepath
            )
            self.manager.update_active_model(ver, state)
            logger.info("[MLEngine] Bootstrapping complete. Active version: v1.0.0")

    def process_incident(self, incident: dict) -> dict:
        """
        Consumes a correlated incident dictionary, extracts features from its alerts,
        queries inference, enqueues learning feedback loops, and returns enriched incident.
        """
        source_ip = incident.get("source_ip", "unknown")
        if source_ip == "unknown":
            return incident

        try:
            alerts = incident.get("alerts", [])
            if not alerts:
                return incident

            latest_alert = alerts[-1]
            
            event_obj = CanonicalEvent(
                event_id=latest_alert.get("alert_id", ""),
                timestamp=latest_alert.get("timestamp", datetime.now(timezone.utc).isoformat()),
                event_type=latest_alert.get("rule_name", "unknown"),
                severity=latest_alert.get("severity", "medium"),
                source={"ip": source_ip},
                destination={"ip": latest_alert.get("affected_host", "")},
                raw_event=latest_alert
            )

            history = self.feature_store.get_entity_features(source_ip)
            ml_res = self.inference_engine.predict_event(event_obj, history)
            
            incident["ml_predictions"] = {
                "threat_category": ml_res["threat_category"],
                "risk_score": ml_res["risk_score"],
                "confidence": ml_res["confidence"],
                "mitre_mapping": ml_res["mitre_mapping"],
                "predicted_next_stage": ml_res["predicted_next_stage"],
                "prediction_reason": ml_res["prediction_reason"]
            }

            history["historical_alert_count"] = history.get("historical_alert_count", 0) + 1
            history["last_risk_score"] = ml_res["risk_score"]
            history["average_risk_score"] = (0.9 * history.get("average_risk_score", 0.0)) + (0.1 * ml_res["risk_score"])
            
            tactic = latest_alert.get("severity", "Discovery")
            if tactic not in history.get("seen_tactics", []):
                history.setdefault("seen_tactics", []).append(tactic)
            history["last_seen"] = datetime.now(timezone.utc).isoformat()
            
            self.feature_store.save_entity_features(source_ip, history)

            # Feedback is now deferred to analyst resolve action in routes
            pass

        except Exception as e:
            logger.error(f"[MLEngine] Error processing incident for IP {source_ip}: {e}")
            incident["ml_predictions"] = None

        return incident

_ml_engine_instance = None

def get_ml_engine() -> MLEngine:
    global _ml_engine_instance
    if _ml_engine_instance is None:
        _ml_engine_instance = MLEngine()
    return _ml_engine_instance
