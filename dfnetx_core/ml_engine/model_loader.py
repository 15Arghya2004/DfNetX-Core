"""
dfnetx_core/ml_engine/model_loader.py
Loader class for resolving and loading model state from serialized checkpoints.
"""
import logging
from dfnetx_core.ml_engine.model_checkpoint import ModelCheckpointManager

logger = logging.getLogger("dfnetx.ml.loader")

class ModelLoader:
    @staticmethod
    def load_model_state(version: str):
        """Loads and returns model state for the given version using checkpoint manager."""
        try:
            model_state = ModelCheckpointManager.load_checkpoint(version)
            return model_state
        except Exception as e:
            logger.error(f"[ModelLoader] Failed to load model state for version {version}: {e}")
            raise
