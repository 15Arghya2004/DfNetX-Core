"""
dfnetx_core/ml_engine/serialization.py
Serialization and integrity checking for Machine Learning models in DfNetX V10.
"""
import pickle
import hashlib
import logging

logger = logging.getLogger("dfnetx.ml.serialization")

def serialize_model(model_obj) -> bytes:
    """Serializes a Python object into bytes using pickle."""
    try:
        return pickle.dumps(model_obj)
    except Exception as e:
        logger.error(f"[Serialization] Failed to serialize model: {e}")
        raise

def deserialize_model(model_bytes: bytes):
    """Deserializes bytes into a Python object using pickle."""
    try:
        return pickle.loads(model_bytes)
    except Exception as e:
        logger.error(f"[Serialization] Failed to deserialize model: {e}")
        raise

def calculate_checksum(data: bytes) -> str:
    """Calculates SHA-256 checksum of a byte stream."""
    return hashlib.sha256(data).hexdigest()

def verify_integrity(data: bytes, expected_checksum: str) -> bool:
    """Verifies that the byte stream matches the expected SHA-256 checksum."""
    if not data or not expected_checksum:
        return False
    return calculate_checksum(data) == expected_checksum
