"""
dfnetx_core/ml_engine/confidence.py
Prediction Confidence Estimator for threat classification, risk, and transitions.
"""
class ConfidenceEstimator:
    @staticmethod
    def estimate_classification_confidence(prob: float, num_historical_samples: int) -> float:
        """Estimates confidence for classification using probability output and density weight."""
        density_weight = min(1.0, float(num_historical_samples) / 10.0)
        conf = 0.7 * prob + 0.3 * density_weight
        return float(round(conf, 2))

    @staticmethod
    def estimate_risk_confidence(num_historical_samples: int) -> float:
        """Estimates confidence for risk regression based on data density."""
        density_weight = min(0.95, 0.5 + float(num_historical_samples) / 50.0)
        return float(round(density_weight, 2))
