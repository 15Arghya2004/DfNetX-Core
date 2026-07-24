"""
dfnetx_core/ml_engine/model_checkpoint.py
Manages saving and loading model state checkpoints to/from disk with integrity checks.
"""
import os
import logging
from dfnetx_core.ml_engine.config import CHECKPOINT_DIR
from dfnetx_core.ml_engine.serialization import (
    serialize_model,
    deserialize_model,
    calculate_checksum,
    verify_integrity
)

logger = logging.getLogger("dfnetx.ml.checkpoint")

class ModelCheckpointManager:
    @staticmethod
    def save_checkpoint(version: str, model_state) -> str:
        """
        Saves the serialized model state to a file and stores its SHA-256 checksum.
        Returns the absolute path of the checkpoint file.
        """
        try:
            filename = f"checkpoint_{version}.pkl"
            filepath = os.path.join(CHECKPOINT_DIR, filename)
            checksum_path = filepath + ".sha256"

            data = serialize_model(model_state)
            checksum = calculate_checksum(data)

            # Write model payload
            with open(filepath, "wb") as f:
                f.write(data)

            # Write checksum
            with open(checksum_path, "w") as f:
                f.write(checksum)

            logger.info(f"[Checkpoint] Saved model checkpoint for version {version} at {filepath}")
            return filepath
        except Exception as e:
            logger.error(f"[Checkpoint] Failed to save checkpoint for version {version}: {e}")
            raise

    @staticmethod
    def load_checkpoint(version: str):
        """
        Loads the model state from a file after validating its SHA-256 checksum integrity.
        """
        try:
            filename = f"checkpoint_{version}.pkl"
            filepath = os.path.join(CHECKPOINT_DIR, filename)
            checksum_path = filepath + ".sha256"

            if not os.path.exists(filepath) or not os.path.exists(checksum_path):
                raise FileNotFoundError(f"Checkpoint or checksum file missing for version: {version}")

            with open(filepath, "rb") as f:
                data = f.read()

            with open(checksum_path, "r") as f:
                expected_checksum = f.read().strip()

            if not verify_integrity(data, expected_checksum):
                raise ValueError(f"Checkpoint integrity verification failed for version {version}. Checksum mismatch.")

            model_state = deserialize_model(data)
            logger.info(f"[Checkpoint] Loaded model checkpoint for version {version} from {filepath}")
            return model_state
        except Exception as e:
            logger.error(f"[Checkpoint] Failed to load checkpoint for version {version}: {e}")
            raise
