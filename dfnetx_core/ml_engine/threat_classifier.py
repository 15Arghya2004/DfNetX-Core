"""
dfnetx_core/ml_engine/threat_classifier.py
Online Multiclass Threat Classifier based on Logistic Regression trained via SGD.
"""
import numpy as np
import logging
from dfnetx_core.ml_engine.config import THREAT_CATEGORIES, LEARNING_RATE_CLASSIFIER

logger = logging.getLogger("dfnetx.ml.threat_classifier")

class OnlineThreatClassifier:
    def __init__(self, num_features: int):
        self.num_features = num_features
        self.categories = THREAT_CATEGORIES
        self.num_classes = len(self.categories)
        self.class_to_idx = {c: i for i, c in enumerate(self.categories)}
        self.weights = np.zeros((self.num_classes, self.num_features), dtype=np.float32)
        self.biases = np.zeros(self.num_classes, dtype=np.float32)

    def _softmax(self, z: np.ndarray) -> np.ndarray:
        shift_z = z - np.max(z)
        exps = np.exp(shift_z)
        return exps / np.sum(exps)

    def predict_proba(self, x: np.ndarray) -> np.ndarray:
        """Returns class probabilities list."""
        z = np.dot(self.weights, x) + self.biases
        return self._softmax(z)

    def predict(self, x: np.ndarray) -> tuple:
        """Returns (predicted_category, confidence_probability)."""
        probas = self.predict_proba(x)
        idx = int(np.argmax(probas))
        return self.categories[idx], float(probas[idx])

    def update(self, x: np.ndarray, true_category: str, lr: float = LEARNING_RATE_CLASSIFIER, bias_only: bool = False):
        """Updates model parameters using Stochastic Gradient Descent (SGD)."""
        if true_category not in self.class_to_idx:
            logger.warning(f"Category {true_category} not in registry schema. Skipping update.")
            return

        target_idx = self.class_to_idx[true_category]
        probas = self.predict_proba(x)

        for c in range(self.num_classes):
            target = 1.0 if c == target_idx else 0.0
            grad = probas[c] - target
            if not bias_only:
                self.weights[c] -= lr * grad * x
            self.biases[c] -= lr * grad
