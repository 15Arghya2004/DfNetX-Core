"""
dfnetx_core/ml_engine/config.py
Configuration constants and hyperparameters for the DfNetX V10 ML Engine.
"""
import os
from dfnetx_core.config.settings import get_settings

settings = get_settings()

# Base directories
ML_DIR = os.path.join(settings.DATA_DIR, "ml_engine")
CHECKPOINT_DIR = os.path.join(ML_DIR, "checkpoints")
REGISTRY_DB_PATH = os.path.join(ML_DIR, "registry.db")

# Create directories
os.makedirs(CHECKPOINT_DIR, exist_ok=True)

# Hyperparameters
LEARNING_RATE_CLASSIFIER = 0.05
LEARNING_RATE_RISK = 0.02
L2_REG_RISK = 0.1
DRIFT_PSI_THRESHOLD = 0.2
DRIFT_Z_THRESHOLD = 3.0

# Predefined categories for hot encoding / schema
MITRE_TACTICS = [
    "Reconnaissance",
    "Resource Development",
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Credential Access",
    "Discovery",
    "Lateral Movement",
    "Collection",
    "Command and Control",
    "Exfiltration",
    "Impact",
    "Unknown"
]

THREAT_CATEGORIES = [
    "reconnaissance",
    "credential_access",
    "lateral_movement",
    "exfiltration",
    "command_execution",
    "persistence",
    "initial_access",
    "unknown"
]

# Staged integration controls
ONLINE_LEARNING_ENABLED = True

