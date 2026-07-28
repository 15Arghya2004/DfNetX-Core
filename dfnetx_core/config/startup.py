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
    "jose": "python-jose[cryptography]",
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


def validate_environment() -> List[str]:
    settings = get_settings()
    errors: List[str] = []

    if settings.AUTH_ENABLED:
        if not settings.DFNETX_API_KEY or settings.DFNETX_API_KEY == "change-me-strong-random-key":
            errors.append(
                "AUTH_ENABLED=true requires a valid DFNETX_API_KEY or DFNETX_API_KEY_FILE. "
                "Set it in .env or provide a Docker secret."
            )
        if not settings.JWT_SECRET_KEY or settings.JWT_SECRET_KEY == "change-me-32-char-minimum-secret":
            errors.append(
                "AUTH_ENABLED=true requires a valid JWT_SECRET_KEY or JWT_SECRET_KEY_FILE. "
                "Set it in .env or provide a Docker secret."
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
