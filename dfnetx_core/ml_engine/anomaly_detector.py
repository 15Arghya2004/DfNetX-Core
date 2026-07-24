"""
dfnetx_core/ml_engine/anomaly_detector.py
Statistical Anomaly Detector tracking frequencies and running numerical metrics using Welford's algorithm.
"""
import numpy as np
import logging
from collections import defaultdict

logger = logging.getLogger("dfnetx.ml.anomaly_detector")

class OnlineAnomalyDetector:
    def __init__(self):
        # Use nested dictionaries serialize-safe
        self.frequencies = {}
        self.total_counts = {}
        self.numeric_stats = {}

    def update_categorical(self, category: str, key: str):
        """Increments count for a categorical feature value."""
        if category not in self.frequencies:
            self.frequencies[category] = {}
            self.total_counts[category] = 0
        
        self.frequencies[category][key] = self.frequencies[category].get(key, 0) + 1
        self.total_counts[category] += 1

    def get_categorical_anomaly_score(self, category: str, key: str) -> float:
        """
        Calculates categorical rarity score: 1.0 - (count / total).
        If the value is completely new, anomaly score is 1.0 (highly rare).
        """
        if category not in self.total_counts:
            return 0.0
        total = self.total_counts[category]
        if total == 0:
            return 0.0
        count = self.frequencies[category].get(key, 0)
        if count == 0:
            return 1.0
        probability = float(count) / float(total)
        return float(1.0 - probability)

    def update_numeric(self, field: str, val: float):
        """Updates online mean and variance using Welford's algorithm."""
        if field not in self.numeric_stats:
            self.numeric_stats[field] = (0.0, 0.0, 0.0)
        
        n, mean, m2 = self.numeric_stats[field]
        n += 1.0
        delta = val - mean
        mean += delta / n
        delta2 = val - mean
        m2 += delta * delta2
        self.numeric_stats[field] = (n, mean, m2)

    def get_numeric_z_score(self, field: str, val: float) -> float:
        """Calculates Z-score: |val - mean| / std_dev."""
        if field not in self.numeric_stats:
            return 0.0
        n, mean, m2 = self.numeric_stats[field]
        if n < 2:
            return 0.0
        variance = m2 / (n - 1.0)
        std_dev = np.sqrt(variance)
        if std_dev == 0.0:
            return 0.0
        z = np.abs(val - mean) / std_dev
        return float(z)

    def process_event(self, event_dict: dict) -> dict:
        """
        Extracts features, updates trackers, and returns categorical and numerical anomaly flags.
        """
        anomalies = {}
        
        src_ip = event_dict.get("source_ip", "unknown")
        self.update_categorical("source_ip", src_ip)
        anomalies["src_ip_rarity"] = self.get_categorical_anomaly_score("source_ip", src_ip)

        dst_port = str(event_dict.get("dst_port", 0))
        self.update_categorical("dst_port", dst_port)
        anomalies["dst_port_rarity"] = self.get_categorical_anomaly_score("dst_port", dst_port)

        file_size = event_dict.get("file_size")
        if file_size is not None:
            try:
                fs = float(file_size)
                z = self.get_numeric_z_score("file_size", fs)
                self.update_numeric("file_size", fs)
                anomalies["file_size_zscore"] = z
            except (ValueError, TypeError):
                pass
        
        return anomalies
