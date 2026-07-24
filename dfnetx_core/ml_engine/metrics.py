"""
dfnetx_core/ml_engine/metrics.py
ML Performance Metrics tracker recording active prediction counts and scoring error history.
"""
import threading

class MLMetricsTracker:
    _instance = None
    _lock = threading.Lock()

    def __new__(cls, *args, **kwargs):
        if not cls._instance:
            with cls._lock:
                if not cls._instance:
                    cls._instance = super(MLMetricsTracker, cls).__new__(cls, *args, **kwargs)
                    cls._instance._initialized = False
        return cls._instance

    def __init__(self):
        if self._initialized:
            return
        self.predictions_count = 0
        self.training_steps_count = 0
        self.avg_inference_latency_ms = 0.0
        self._metrics_lock = threading.Lock()
        self._initialized = True

    def record_inference(self, latency_ms: float):
        with self._metrics_lock:
            self.predictions_count += 1
            self.avg_inference_latency_ms = (0.95 * self.avg_inference_latency_ms) + (0.05 * latency_ms)

    def record_training_step(self):
        with self._metrics_lock:
            self.training_steps_count += 1

    def get_stats(self) -> dict:
        with self._metrics_lock:
            return {
                "predictions_count": self.predictions_count,
                "training_steps_count": self.training_steps_count,
                "avg_inference_latency_ms": round(self.avg_inference_latency_ms, 3)
            }
