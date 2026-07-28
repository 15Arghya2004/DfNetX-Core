"""
dfnetx_core/ml_engine/online_learning.py
Asynchronous online training loop consuming labeled samples from feedback queues.
"""
import queue
import threading
import time
import logging
from dfnetx_core.ml_engine.trainer import OnlineTrainer
from dfnetx_core.ml_engine.model_manager import ModelManager
from dfnetx_core.ml_engine.model_checkpoint import ModelCheckpointManager
from dfnetx_core.ml_engine.metrics import MLMetricsTracker

logger = logging.getLogger("dfnetx.ml.learning")

_learning_queue = queue.Queue(maxsize=5000)
_learning_worker = None

def get_learning_queue() -> queue.Queue:
    return _learning_queue

class OnlineLearningWorker(threading.Thread):
    def __init__(self):
        super().__init__(name="dfnetx-ml-learning-worker", daemon=True)
        self.trainer = OnlineTrainer()
        self.manager = ModelManager()
        self.tracker = MLMetricsTracker()
        self.running = True
        self.validation_cache = []

    def run(self):
        logger.info("[LearningWorker] Asynchronous online learning loop started.")
        from dfnetx_core.ml_engine.serialization import serialize_model, deserialize_model
        from dfnetx_core.ml_engine.evaluator import ModelEvaluator

        while self.running:
            try:
                task = _learning_queue.get(timeout=2.0)
                try:
                    state = self.manager.get_active_model()
                    if state:
                        self.validation_cache.append({
                            "x_vec": task["x_vec"],
                            "y_category": task.get("y_category"),
                            "y_risk": task.get("y_risk"),
                            "current_stage": task.get("current_stage"),
                            "next_stage": task.get("next_stage")
                        })
                        if len(self.validation_cache) > 200:
                            self.validation_cache.pop(0)

                        candidate_state = deserialize_model(serialize_model(state))
                        bias_only = len(self.validation_cache) < 10
                        updated_candidate = self.trainer.train_step(
                            model_state=candidate_state,
                            x_vec=task["x_vec"],
                            y_category=task.get("y_category"),
                            y_risk=task.get("y_risk"),
                            current_stage=task.get("current_stage"),
                            next_stage=task.get("next_stage"),
                            bias_only=bias_only
                        )
                        self.tracker.record_training_step()

                        metrics = ModelEvaluator.evaluate_model(updated_candidate, self.validation_cache)
                        is_valid = True
                        if metrics.get("accuracy", 1.0) < 0.80 or metrics.get("risk_rmse", 0.0) > 15.0:
                            is_valid = False

                        if is_valid:
                            version = self.manager.get_active_version()
                            ModelCheckpointManager.save_checkpoint(version, updated_candidate)
                            self.manager.update_active_model(version, updated_candidate)
                            logger.info(f"[LearningWorker] Candidate model validated successfully (accuracy={metrics.get('accuracy')}, rmse={metrics.get('risk_rmse')}). Promoted.")
                        else:
                            logger.warning(f"[LearningWorker] Candidate model validation failed (accuracy={metrics.get('accuracy')}, rmse={metrics.get('risk_rmse')}). Discarding candidate.")
                except Exception as e:
                    logger.error(f"[LearningWorker] Error updating weights: {e}")
                finally:
                    _learning_queue.task_done()
            except queue.Empty:
                continue
            except Exception as e:
                logger.error(f"[LearningWorker] Unexpected worker loop error: {e}")

    def stop(self):
        self.running = False

def start_learning_worker():
    global _learning_worker
    from dfnetx_core.ml_engine.config import ONLINE_LEARNING_ENABLED
    if not ONLINE_LEARNING_ENABLED:
        logger.info("[LearningWorker] Online learning is disabled via config. Skipping thread start.")
        return
    if _learning_worker is None:
        _learning_worker = OnlineLearningWorker()
        _learning_worker.start()

def stop_learning_worker():
    global _learning_worker
    if _learning_worker is not None:
        _learning_worker.stop()
        _learning_worker.join()
        _learning_worker = None
