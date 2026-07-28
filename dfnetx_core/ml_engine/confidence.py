"""
dfnetx_core/ml_engine/confidence.py
Prediction Confidence Estimator and Confidence Fusion Engine.
"""
import numpy as np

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


class ConfidenceFusionEngine:
    @staticmethod
    def calculate_fused_confidence(
        rule_conf: float,
        ml_conf: float,
        ti_conf: float,
        hist_conf: float,
        campaign_conf: float,
        asset_conf: float,
        num_historical_samples: int
    ) -> float:
        """
        Synthesizes multiple telemetry signals into a calibrated confidence score.
        C_F = PlattScale(w_i * C_i) * Dampening(D)
        """
        # 1. Default Weights assignment
        weights = {
            "rule": 0.25,
            "ml": 0.20,
            "ti": 0.20,
            "hist": 0.15,
            "campaign": 0.10,
            "asset": 0.10
        }
        
        # 2. Weighted Sum Calculation
        weighted_sum = (
            weights["rule"] * float(rule_conf or 0.5) +
            weights["ml"] * float(ml_conf or 0.5) +
            weights["ti"] * float(ti_conf or 0.0) +
            weights["hist"] * float(hist_conf or 0.5) +
            weights["campaign"] * float(campaign_conf or 0.0) +
            weights["asset"] * float(asset_conf or 0.3)
        )
        
        # 3. Platt Scaling Calibration: Logistic transform (A=2.5, B=-1.25)
        # Calibrates raw sum into empirical probability range
        A, B = 2.5, -1.25
        calibrated = 1.0 / (1.0 + np.exp(-(A * weighted_sum + B)))
        
        # 4. Data Density Dampening
        # Ensures low sample counts penalize the confidence
        # Psi(D) = 1.0 - exp(-0.15 * N)
        N = max(0, num_historical_samples)
        dampening = 1.0 - np.exp(-0.15 * N)
        
        # Final combined confidence clamped to [0.0, 0.99]
        final_conf = float(calibrated * dampening)
        return float(round(max(0.0, min(0.99, final_conf)), 2))
