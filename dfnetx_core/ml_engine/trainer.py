"""
dfnetx_core/ml_engine/trainer.py
Online Trainer coordinating parameter updates across classification, risk, and predictor sub-models.
"""
import logging
import numpy as np

logger = logging.getLogger("dfnetx.ml.trainer")

class OnlineTrainer:
    def __init__(self):
        pass

    def train_step(self, model_state: dict, x_vec: np.ndarray, y_category: str = None, y_risk: float = None, current_stage: str = None, next_stage: str = None, bias_only: bool = False) -> dict:
        """
        Executes online parameter training step on the active model state.
        Returns the updated model state dictionary.
        """
        try:
            x_arr = np.array(x_vec, dtype=np.float32)
            classifier = model_state.get("threat_classifier")
            if classifier and y_category is not None:
                classifier.update(x_arr, y_category, bias_only=bias_only)

            scorer = model_state.get("risk_scorer")
            if scorer and y_risk is not None:
                scorer.update(x_arr, y_risk, bias_only=bias_only)

            predictor = model_state.get("attack_predictor")
            if predictor and current_stage is not None and next_stage is not None:
                predictor.update_transition(current_stage, next_stage)

        except Exception as e:
            logger.error(f"[Trainer] Online learning update failed: {e}")
            raise

        return model_state
