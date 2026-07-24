"""
dfnetx_core/ml_engine/tests/test_ml_engine.py
Unit tests for all DfNetX V10 ML Engine components.
"""
import unittest
import numpy as np
from dfnetx_core.ml_engine.feature_pipeline import FeaturePipeline
from dfnetx_core.ml_engine.threat_classifier import OnlineThreatClassifier
from dfnetx_core.ml_engine.risk_scorer import OnlineRiskScorer
from dfnetx_core.ml_engine.anomaly_detector import OnlineAnomalyDetector
from dfnetx_core.ml_engine.attack_predictor import OnlineAttackPredictor
from dfnetx_core.ml_engine.explainability import ExplainabilityEngine
from dfnetx_core.ml_engine.drift_detector import DriftDetector
from dfnetx_core.normalization.schema import CanonicalEvent
from datetime import datetime, timezone


def _make_event(severity="medium", event_type="port_scan", src_ip="10.0.0.1"):
    return CanonicalEvent(
        event_id="unit-test-1",
        timestamp=datetime.now(timezone.utc).isoformat(),
        event_type=event_type,
        severity=severity,
        source={"ip": src_ip, "port": 4444},
        destination={"ip": "192.168.1.1", "port": 80},
        raw_event={"destination_criticality": 0.5, "ti_enrichment": {}}
    )


class TestFeaturePipeline(unittest.TestCase):
    def setUp(self):
        self.pipeline = FeaturePipeline()

    def test_extract_and_vectorize(self):
        event = _make_event(severity="critical")
        history = {"historical_alert_count": 10, "average_risk_score": 55.0}
        feat = self.pipeline.extract_features(event, history)
        vec = self.pipeline.to_vector(feat)
        self.assertEqual(len(vec), len(self.pipeline.feature_names))
        self.assertEqual(feat["severity_score"], 1.0)

    def test_history_defaults(self):
        event = _make_event()
        feat = self.pipeline.extract_features(event, {})
        self.assertEqual(feat["historical_alerts"], 0)
        self.assertEqual(feat["average_historical_risk"], 0.0)


class TestOnlineThreatClassifier(unittest.TestCase):
    def test_predict_and_update(self):
        clf = OnlineThreatClassifier(num_features=26)
        x = np.zeros(26)
        cat, prob = clf.predict(x)
        self.assertIsInstance(cat, str)
        self.assertIsInstance(prob, float)
        clf.update(x, "exfiltration")
        cat2, _ = clf.predict(x)
        self.assertIsInstance(cat2, str)


class TestOnlineRiskScorer(unittest.TestCase):
    def test_predict_and_update(self):
        scorer = OnlineRiskScorer(num_features=26)
        scorer.weights[0] = 40.0
        x = np.zeros(26)
        x[0] = 1.0
        risk = scorer.predict(x)
        self.assertGreater(risk, 0.0)
        scorer.update(x, 90.0)
        risk2 = scorer.predict(x)
        self.assertGreater(risk2, 0.0)


class TestOnlineAnomalyDetector(unittest.TestCase):
    def test_numeric_zscore_anomaly(self):
        detector = OnlineAnomalyDetector()
        # Seed with varying values to establish non-zero variance
        for i in range(50):
            detector.update_numeric("risk", float(i % 10))
        baseline_z = detector.get_numeric_z_score("risk", 5.0)
        self.assertIsInstance(baseline_z, float)
        # Extreme outlier must score higher than an in-distribution value
        anomaly_z = detector.get_numeric_z_score("risk", 9999.0)
        self.assertGreater(anomaly_z, baseline_z)



class TestOnlineAttackPredictor(unittest.TestCase):
    def test_markov_transition(self):
        predictor = OnlineAttackPredictor()
        predictor.update_transition("Discovery", "Lateral Movement")
        next_stage, prob = predictor.predict_next_stage("Discovery")
        self.assertIsInstance(next_stage, str)
        self.assertIsInstance(prob, float)


class TestExplainabilityEngine(unittest.TestCase):
    def test_contributions_and_reason(self):
        weights = np.zeros(26)
        weights[0] = 30.0
        weights[5] = -10.0
        feature_names = [f"feat_{i}" for i in range(26)]
        x = np.ones(26)
        contribs = ExplainabilityEngine.explain_risk(x, weights, feature_names)
        self.assertIn("feat_0", contribs)
        reason = ExplainabilityEngine.build_reason_string(contribs)
        self.assertIsInstance(reason, str)
        self.assertGreater(len(reason), 0)


class TestDriftDetector(unittest.TestCase):
    def test_no_drift_before_baseline(self):
        detector = DriftDetector(baseline_distribution=None, window_size=100)
        for _ in range(50):
            detector.add_sample(np.ones(26) * 0.5)
        self.assertFalse(detector.check_drift())

    def test_drift_detected_after_shift(self):
        baseline = np.ones((100, 26)) * 0.5
        detector = DriftDetector(baseline_distribution=baseline, window_size=100)
        for _ in range(100):
            detector.add_sample(np.ones(26) * 5.0)
        self.assertTrue(detector.check_drift())


if __name__ == "__main__":
    unittest.main()
