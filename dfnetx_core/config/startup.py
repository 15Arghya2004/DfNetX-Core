import glob
import importlib.util
import logging
import os
from typing import List

from dfnetx_core.config.settings import get_settings
from dfnetx_core.ml_engine.config import CHECKPOINT_DIR, REGISTRY_DB_PATH

logger = logging.getLogger("dfnetx.startup")

REQUIRED_DEPENDENCIES = {
    "fastapi": "fastapi",
    "uvicorn": "uvicorn",
    "pydantic": "pydantic",
    "pydantic_settings": "pydantic-settings",
    "yaml": "pyyaml",
    "jsonschema": "jsonschema",
    "jwt": "PyJWT",
    "passlib": "passlib[bcrypt]",
    "multipart": "python-multipart",
    "aiofiles": "aiofiles",
    "reportlab": "reportlab",
    "requests": "requests",
    "watchdog": "watchdog",
    "numpy": "numpy",
    "websockets": "websockets",
}

OPTIONAL_DEPENDENCIES = {
    "openai": "openai",
    "google.generativeai": "google-generativeai",
}


def _check_module_present(module_name: str) -> bool:
    try:
        spec = importlib.util.find_spec(module_name)
        return spec is not None
    except (ImportError, ModuleNotFoundError):
        return False


def _format_dependency(name: str) -> str:
    return REQUIRED_DEPENDENCIES.get(name) or OPTIONAL_DEPENDENCIES.get(name) or name


def validate_dependencies() -> List[str]:
    missing = []
    for module_name, package_name in REQUIRED_DEPENDENCIES.items():
        if not _check_module_present(module_name):
            missing.append(f"{package_name} ({module_name})")
    return missing


# Minimum secret lengths enforced when authentication is enabled.
MIN_API_KEY_LENGTH = 24
MIN_JWT_SECRET_LENGTH = 32

# Placeholder / documentation / test values that must never protect a deployment
# (compared case-insensitively). Values are not echoed back in error messages.
KNOWN_WEAK_SECRETS = {
    "change-me-strong-random-key",
    "change-me-32-char-minimum-secret",
    "testkey",
    "test-key",
    "dev-key",
    "dev-secret-32-chars-minimum!!",
    "changeme",
    "change-me",
    "secret",
    "password",
    "admin",
    "dfnetx",
    "your-api-key",
    "your-secret-key",
    "your-strong-api-key-here",   # README secrets/ example
    "your-jwt-secret-32chars+",   # README secrets/ example
}

_GENERATE_HINT = "Generate one with: python -c \"import secrets; print(secrets.token_urlsafe(32))\""


def secret_weakness(value: str, min_length: int) -> str:
    """Return a reason the secret is weak, or "" if it is acceptable."""
    if not value:
        return "is not set"
    lowered = value.strip().lower()
    if lowered in KNOWN_WEAK_SECRETS or lowered.startswith(("change-me", "changeme")):
        return "is a known placeholder/default value"
    if len(value) < min_length:
        return f"is shorter than {min_length} characters"
    if len(set(value)) < 8:
        return "has too little variety (fewer than 8 distinct characters)"
    return ""


def validate_environment() -> List[str]:
    settings = get_settings()
    errors: List[str] = []

    if settings.AUTH_ENABLED:
        reason = secret_weakness(settings.DFNETX_API_KEY, MIN_API_KEY_LENGTH)
        if reason:
            errors.append(
                f"AUTH_ENABLED=true requires a strong DFNETX_API_KEY (or DFNETX_API_KEY_FILE): "
                f"the configured value {reason}. {_GENERATE_HINT}"
            )
        reason = secret_weakness(settings.JWT_SECRET_KEY, MIN_JWT_SECRET_LENGTH)
        if reason:
            errors.append(
                f"AUTH_ENABLED=true requires a strong JWT_SECRET_KEY (or JWT_SECRET_KEY_FILE): "
                f"the configured value {reason}. {_GENERATE_HINT}"
            )
    else:
        logger.warning(
            "\n" + "!" * 78 + "\n"
            "!! SECURITY WARNING: DFNETX_AUTH_ENABLED=false — authentication is DISABLED.\n"
            "!! Every API route and the live WebSocket accept anonymous callers as admin.\n"
            "!! Use this only on an isolated development machine, never on a shared host.\n"
            + "!" * 78
        )

    paths_to_check = [
        settings.DATA_DIR,
        os.path.dirname(settings.event_bus_db),
        os.path.dirname(settings.events_db),
        os.path.dirname(settings.predictions_db),
        os.path.dirname(settings.investigations_db),
        os.path.dirname(settings.connectors_config),
        os.path.dirname(settings.rules_dir),
        os.path.dirname(settings.custom_rules_dir),
    ]

    for path in sorted(set(paths_to_check)):
        if not path:
            continue
        try:
            os.makedirs(path, exist_ok=True)
        except Exception as exc:
            errors.append(f"Unable to create or access path '{path}': {exc}")

    return errors


def validate_model_assets() -> List[str]:
    warnings: List[str] = []
    if not os.path.isdir(CHECKPOINT_DIR):
        warnings.append(
            f"ML checkpoint directory '{CHECKPOINT_DIR}' is missing. "
            "DfNetX will bootstrap a default model at first startup, but production model artifacts are not packaged."
        )
    else:
        matched = glob.glob(os.path.join(CHECKPOINT_DIR, "checkpoint_*.pkl"))
        if not matched:
            warnings.append(
                f"No model checkpoint files found in '{CHECKPOINT_DIR}'. "
                "A default model will be bootstrapped if needed, but no production model package is present."
            )

    if not os.path.exists(REGISTRY_DB_PATH):
        warnings.append(
            f"ML model registry database '{REGISTRY_DB_PATH}' does not exist yet. "
            "It will be initialized on startup, but pre-packaged registry metadata is not available."
        )
    return warnings


def validate_optional_dependencies() -> List[str]:
    missing = []
    for module_name, package_name in OPTIONAL_DEPENDENCIES.items():
        if not _check_module_present(module_name):
            missing.append(f"{package_name} ({module_name})")
    return missing


def run_preflight_checks() -> dict:
    results = {
        "dependencies_missing": validate_dependencies(),
        "optional_dependencies_missing": validate_optional_dependencies(),
        "environment_errors": validate_environment(),
        "model_warnings": validate_model_assets(),
    }

    errors: List[str] = []
    if results["dependencies_missing"]:
        errors.append(
            "Missing dependencies:\n  - " + "\n  - ".join(results["dependencies_missing"])
        )
    if results["environment_errors"]:
        errors.append(
            "Configuration errors:\n  - " + "\n  - ".join(results["environment_errors"])
        )

    if errors:
        raise RuntimeError("Startup validation failed.\n" + "\n".join(errors))

    if results["model_warnings"]:
        for warning in results["model_warnings"]:
            logger.warning(warning)

    if results["optional_dependencies_missing"]:
        logger.warning(
            "Optional AI dependencies are not installed: %s. "
            "AI connectors will remain disabled until these packages are installed.",
            ", ".join(results["optional_dependencies_missing"])
        )

    return results
