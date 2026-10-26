"""
dfnetx_core/config/settings.py
Centralized environment-driven configuration for DfNetX V7.
All secrets are sourced exclusively from environment variables.
"""
import os
from functools import lru_cache

def _read_file_if_exists(filepath: str) -> str:
    if filepath and os.path.exists(filepath):
        try:
            with open(filepath, "r", encoding="utf-8") as f:
                return f.read().strip()
        except Exception:
            pass
    return ""


def _get_secret(key: str, default: str = "") -> str:
    def _is_valid_secret(value: str) -> bool:
        return bool(value and value != default)

    # 1. Prefer a file path from an explicit <KEY>_FILE environment variable.
    file_path_env = os.getenv(f"{key}_FILE")
    if file_path_env:
        val = _read_file_if_exists(file_path_env)
        if _is_valid_secret(val):
            return val

    # 2. Next, prefer a Docker secret file mounted under /run/secrets/<key_lower>.
    fallback_file = f"/run/secrets/{key.lower()}"
    if os.path.exists(fallback_file):
        val = _read_file_if_exists(fallback_file)
        if _is_valid_secret(val):
            return val

    # 3. Finally, use the direct environment variable when available.
    env_val = os.getenv(key, "")
    if _is_valid_secret(env_val.strip()):
        return env_val.strip()

    return default


class Settings:
    # ── Platform Security ──────────────────────────────────────
    DFNETX_API_KEY: str = _get_secret("DFNETX_API_KEY", "change-me-strong-random-key")
    JWT_SECRET_KEY: str = _get_secret("JWT_SECRET_KEY", "change-me-32-char-minimum-secret")
    JWT_ALGORITHM: str = "HS256"
    JWT_EXPIRE_MINUTES: int = int(os.getenv("JWT_EXPIRE_MINUTES", "480"))
    AUTH_ENABLED: bool = os.getenv("DFNETX_AUTH_ENABLED", "true").lower() == "true"
    # Interactive API docs (/docs, /redoc, /openapi.json). Off by default; enable only
    # for local development.
    ENABLE_DOCS: bool = os.getenv("DFNETX_ENABLE_DOCS", "false").lower() == "true"

    @property
    def WS_ALLOWED_ORIGINS(self) -> list:
        """Extra browser origins allowed to open /ws/live (comma-separated
        DFNETX_WS_ALLOWED_ORIGINS, e.g. "https://soc.example.com"). Same-origin
        requests (Origin host:port == Host header) are always allowed."""
        raw = os.getenv("DFNETX_WS_ALLOWED_ORIGINS", "")
        return [o.strip().rstrip("/").lower() for o in raw.split(",") if o.strip()]

    # ── AI Integration ─────────────────────────────────────────
    OPENAI_API_KEY: str = _get_secret("OPENAI_API_KEY", "")
    GEMINI_API_KEY: str = _get_secret("GEMINI_API_KEY", "")

    # ── Threat Intelligence Connectors ────────────────────────
    VIRUSTOTAL_API_KEY: str = _get_secret("VIRUSTOTAL_API_KEY", "")
    ABUSEIPDB_API_KEY: str = _get_secret("ABUSEIPDB_API_KEY", "")
    SHODAN_API_KEY: str = _get_secret("SHODAN_API_KEY", "")
    GEOIP_API_KEY: str = _get_secret("GEOIP_API_KEY", "")

    @property
    def CUSTOM_FEED_URL(self) -> str:
        return os.getenv("CUSTOM_FEED_URL", "")

    # ── SIEM / EDR Connectors ──────────────────────────────────────
    WAZUH_URL: str = os.getenv("WAZUH_URL", "")
    WAZUH_API_KEY: str = _get_secret("WAZUH_API_KEY", "")
    WAZUH_USERNAME: str = os.getenv("WAZUH_USERNAME", "")
    WAZUH_PASSWORD: str = _get_secret("WAZUH_PASSWORD", "")
    SIEM_WEBHOOK_URL: str = os.getenv("SIEM_WEBHOOK_URL", "")

    # ── Collector Configuration ────────────────────────────────────
    # Path inside the Wazuh container (shared volume)
    WAZUH_ALERTS_PATH: str = os.getenv("WAZUH_ALERTS_PATH", "/var/ossec/logs/alerts/alerts.json")
    # Suricata eve.json path inside suricata collector container
    SURICATA_EVE_PATH: str = os.getenv("SURICATA_EVE_PATH", "/var/log/suricata/eve.json")
    # Internal API URL (used by collector containers to reach dfnetx-core)
    DFNETX_API_URL: str = os.getenv("DFNETX_API_URL", "http://dfnetx-core:8000")

    # ── Storage ────────────────────────────────────────────────
    @property
    def DATA_DIR(self) -> str:
        return os.getenv("DATA_DIR", "/data")

    # ── Logging ────────────────────────────────────────────────
    LOG_LEVEL: str = os.getenv("LOG_LEVEL", "INFO")

    # ── Server ─────────────────────────────────────────────────
    HOST: str = os.getenv("HOST", "0.0.0.0")
    PORT: int = int(os.getenv("PORT", "8000"))

    # ── Enterprise Queueing Configuration ──────────────────────────
    QUEUE_SIZE: int = int(os.getenv("QUEUE_SIZE", "50000"))
    QUEUE_WORKERS: int = int(os.getenv("QUEUE_WORKERS", "4"))
    ACK_TIMEOUT: int = int(os.getenv("ACK_TIMEOUT", "30"))
    VISIBILITY_TIMEOUT: int = int(os.getenv("VISIBILITY_TIMEOUT", "30"))
    RETRY_COUNT: int = int(os.getenv("RETRY_COUNT", "3"))
    BACKPRESSURE_LIMIT: int = int(os.getenv("BACKPRESSURE_LIMIT", "40000"))
    DLQ_ENABLED: bool = os.getenv("DLQ_ENABLED", "true").lower() == "true"

    # ── Derived Paths ──────────────────────────────────────────
    @property
    def rules_dir(self) -> str:
        return os.path.join(self.DATA_DIR, "rule-repository")

    @property
    def custom_rules_dir(self) -> str:
        return os.path.join(self.DATA_DIR, "custom-rules", "active")

    @property
    def event_bus_db(self) -> str:
        return os.path.join(self.DATA_DIR, "event_bus", "events.db")

    @property
    def predictions_db(self) -> str:
        return os.path.join(self.DATA_DIR, "predictions", "predictions.db")

    @property
    def investigations_db(self) -> str:
        return os.path.join(self.DATA_DIR, "investigations", "investigations.db")

    @property
    def exports_dir(self) -> str:
        return os.path.join(self.DATA_DIR, "exports")

    @property
    def connectors_config(self) -> str:
        return os.path.join(self.DATA_DIR, "connectors", "config.json")

    @property
    def events_db(self) -> str:
        """Persistent event store for dashboard consumption."""
        return os.path.join(self.DATA_DIR, "events", "events.db")

    def ensure_dirs(self):
        """Create all required data directories on startup."""
        dirs = [
            self.rules_dir,
            self.custom_rules_dir,
            os.path.dirname(self.event_bus_db),
            os.path.dirname(self.predictions_db),
            os.path.dirname(self.investigations_db),
            self.exports_dir,
            os.path.dirname(self.connectors_config),
            os.path.dirname(self.events_db),
        ]
        for d in dirs:
            os.makedirs(d, exist_ok=True)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
