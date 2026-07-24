"""
dfnetx_core/ml_engine/versioning.py
Model versioning utilities. Defines version formats and schema hashing.
"""
import hashlib
import json

class ModelVersion:
    @staticmethod
    def generate_version(major: int, minor: int, patch: int) -> str:
        return f"v{major}.{minor}.{patch}"

    @staticmethod
    def calculate_schema_hash(features_list: list) -> str:
        """Calculates a unique hash for the feature schema layout to verify compatibility."""
        sorted_features = sorted([str(f) for f in features_list])
        serialized = json.dumps(sorted_features).encode()
        return hashlib.sha256(serialized).hexdigest()[:16]
