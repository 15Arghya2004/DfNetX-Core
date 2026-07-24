"""
dfnetx_core/ml_engine/inference.py
Unified Inference Engine executing risk scores, threat classification, anomaly metrics, and attack forecasting.
"""
import time
import logging
import numpy as np
from dfnetx_core.normalization.schema import CanonicalEvent
from dfnetx_core.ml_engine.model_manager import ModelManager
from dfnetx_core.ml_engine.feature_pipeline import FeaturePipeline
from dfnetx_core.ml_engine.confidence import ConfidenceEstimator
from dfnetx_core.ml_engine.explainability import ExplainabilityEngine
from dfnetx_core.ml_engine.metrics import MLMetricsTracker
from dfnetx_core.ml_engine.drift_detector import DriftDetector

logger = logging.getLogger("dfnetx.ml.inference")

class MLInferenceEngine:
    def __init__(self):
        self.manager = ModelManager()
        self.pipeline = FeaturePipeline()
        self.metrics_tracker = MLMetricsTracker()
        self.drift_detector = None
        self._init_drift_detector()

    def _init_drift_detector(self):
        try:
            self.drift_detector = DriftDetector(baseline_distribution=None)
        except Exception:
            pass

    def predict_event(self, event: CanonicalEvent, history: dict) -> dict:
        """
        Executes ML predictions for an event.
        Guarantees try-except safety, falling back to default threat metrics on failures.
        """
        start_time = time.perf_counter()
        try:
            feat_dict = self.pipeline.extract_features(event, history)
            x_vec = self.pipeline.to_vector(feat_dict)

            if self.drift_detector:
                self.drift_detector.add_sample(x_vec)

            state = self.manager.get_active_model()
            if not state:
                raise ValueError("Active model not loaded in manager.")

            classifier = state.get("threat_classifier")
            pred_cat = "unknown"
            class_prob = 0.5
            if classifier:
                pred_cat, class_prob = classifier.predict(x_vec)

            scorer = state.get("risk_scorer")
            risk_score = float(event.raw_event.get("risk_score", 40.0))
            if scorer:
                risk_score = scorer.predict(x_vec)

            predictor = state.get("attack_predictor")
            pred_next_stage = "Unknown"
            next_stage_prob = 0.0
            if predictor:
                current_stage = "Discovery"
                threat_mapping = event.threat.mitre_tactics
                if threat_mapping and len(threat_mapping) > 0:
                    current_stage = threat_mapping[0]
                pred_next_stage, next_stage_prob = predictor.predict_next_stage(current_stage)

            num_alerts = history.get("historical_alert_count", 0)
            confidence = ConfidenceEstimator.estimate_classification_confidence(class_prob, num_alerts)

            contributions = {}
            if scorer:
                contributions = ExplainabilityEngine.explain_risk(x_vec, scorer.weights, self.pipeline.feature_names)
            reason = ExplainabilityEngine.build_reason_string(contributions)

            latency_ms = (time.perf_counter() - start_time) * 1000.0
            self.metrics_tracker.record_inference(latency_ms)

            mitre_mapping = []
            if pred_cat != "unknown":
                mitre_mapping.append({"tactic": pred_cat.replace("_", " ").title()})

            return {
                "threat_category": pred_cat,
                "risk_score": float(round(risk_score, 1)),
                "confidence": confidence,
                "mitre_mapping": mitre_mapping,
                "predicted_next_stage": pred_next_stage,
                "prediction_reason": reason,
                "feature_contributions": contributions,
                "x_vec": x_vec.tolist()
            }

        except Exception as e:
            logger.warning(f"[Inference] ML Inference failed, returning graceful baseline: {e}")
            latency_ms = (time.perf_counter() - start_time) * 1000.0
            self.metrics_tracker.record_inference(latency_ms)
            
            base_risk = float(event.raw_event.get("risk_score", 30.0))
            return {
                "threat_category": "unknown",
                "risk_score": base_risk,
                "confidence": 0.70,
                "mitre_mapping": [],
                "predicted_next_stage": "Unknown",
                "prediction_reason": f"Fallback: Default scoring. ML Engine Offline ({e}).",
                "feature_contributions": {},
                "x_vec": []
            }
