"""
dfnetx_core/ml_engine/risk_scorer.py
Online Risk Scorer using Ridge Regression model trained via SGD.
"""
import numpy as np
from dfnetx_core.ml_engine.config import LEARNING_RATE_RISK, L2_REG_RISK

class OnlineRiskScorer:
    def __init__(self, num_features: int):
        self.num_features = num_features
        self.weights = np.zeros(self.num_features, dtype=np.float32)
        self.bias = 40.0

    def predict(self, x: np.ndarray) -> float:
        """Calculate continuous risk score scaled between 0 and 100."""
        score = np.dot(self.weights, x) + self.bias
        return float(np.clip(score, 0.0, 100.0))

    def update(self, x: np.ndarray, true_score: float, lr: float = LEARNING_RATE_RISK, reg: float = L2_REG_RISK, bias_only: bool = False):
        """Updates weights and bias using Stochastic Gradient Descent with L2 penalty."""
        score = np.dot(self.weights, x) + self.bias
        error = score - true_score
        grad_w = error * x + reg * self.weights
        grad_b = error
        if not bias_only:
            self.weights -= lr * grad_w
        self.bias -= lr * grad_b
