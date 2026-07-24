"""
dfnetx_core/ml_engine/feedback.py
ML Feedback loop receiver capturing analyst decisions and forwarding labeled samples to trainer.
"""
import logging
from dfnetx_core.ml_engine.online_learning import get_learning_queue

logger = logging.getLogger("dfnetx.ml.feedback")

class MLFeedbackReceiver:
    def __init__(self):
        self.queue = get_learning_queue()

    def submit_feedback(self, x_vec, true_category: str = None, true_risk: float = None, current_stage: str = None, next_stage: str = None):
        """
        Pushes a labeled threat sample into the asynchronous online training queue.
        """
        from dfnetx_core.ml_engine.config import ONLINE_LEARNING_ENABLED
        if not ONLINE_LEARNING_ENABLED:
            return

        task = {
            "x_vec": x_vec,
            "y_category": true_category,
            "y_risk": true_risk,
            "current_stage": current_stage,
            "next_stage": next_stage
        }
        try:
            self.queue.put_nowait(task)
            logger.info("[Feedback] Labeled training sample enqueued for online SGD update.")
        except Exception as e:
            logger.warning(f"[Feedback] Learning queue is full, dropping training sample: {e}")
