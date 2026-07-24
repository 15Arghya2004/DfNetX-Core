"""
dfnetx_core/ml_engine/drift_detector.py
Online feature drift detector tracking sliding-window population stability index (PSI).
"""
import numpy as np
import logging

logger = logging.getLogger("dfnetx.ml.drift")

class DriftDetector:
    def __init__(self, baseline_distribution: np.ndarray = None, window_size: int = 1000):
        self.window_size = window_size
        self.baseline = baseline_distribution
        self.history = []

    def add_sample(self, x: np.ndarray) -> bool:
        """
        Adds a sample feature vector to the sliding window history.
        Returns True if a drift check was executed in this step.
        """
        self.history.append(x)
        if len(self.history) > self.window_size:
            self.history.pop(0)

        # Run drift check periodically when window is filled
        if len(self.history) == self.window_size and len(self.history) % 100 == 0:
            return self.check_drift()
        return False

    def calculate_psi(self, baseline: np.ndarray, actual: np.ndarray, bins: int = 10) -> float:
        """Computes the Population Stability Index between two continuous variables."""
        try:
            min_val = min(baseline.min(), actual.min())
            max_val = max(baseline.max(), actual.max())
            if min_val == max_val:
                return 0.0

            bin_edges = np.linspace(min_val, max_val, bins + 1)
            b_counts, _ = np.histogram(baseline, bins=bin_edges)
            a_counts, _ = np.histogram(actual, bins=bin_edges)

            eps = 1e-4
            b_pct = (b_counts + eps) / (len(baseline) + eps * bins)
            a_pct = (a_counts + eps) / (len(actual) + eps * bins)

            psi = np.sum((a_pct - b_pct) * np.log(a_pct / b_pct))
            return float(psi)
        except Exception as e:
            logger.error(f"[DriftDetector] PSI calculation error: {e}")
            return 0.0

    def check_drift(self) -> bool:
        """
        Runs PSI calculations across all features.
        Returns True if drift threshold is exceeded on any feature.
        If no baseline has been set, promotes the current window to baseline
        and returns False (first window is always treated as the reference).
        """
        if len(self.history) < self.window_size:
            return False

        if self.baseline is None:
            self.baseline = np.array(self.history)
            logger.info("[DriftDetector] Baseline initialized from first live window (%d samples).", self.window_size)
            return False

        actual_arr = np.array(self.history)
        num_features = actual_arr.shape[1]

        drift_detected = False
        for i in range(num_features):
            # Safe slice regardless of ndim
            b_feat = self.baseline[:, i] if self.baseline.ndim > 1 else self.baseline
            a_feat = actual_arr[:, i]
            
            psi = self.calculate_psi(b_feat, a_feat)
            if psi > 0.2:
                logger.warning(f"[DriftDetector] Drift detected in Feature {i}: PSI = {psi:.4f}")
                drift_detected = True

                try:
                    from dfnetx_core.storage.event_store import get_event_store
                    get_event_store().store_timeline_event(
                        event_type="ml_drift",
                        ref_id=f"feat-{i}",
                        description=f"ML Feature Drift detected: PSI={psi:.3f} on Feature {i}",
                        source_ip="ml-engine",
                        severity="medium"
                    )
                except Exception:
                    pass

        return drift_detected
