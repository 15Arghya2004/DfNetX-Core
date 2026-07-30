"""
dfnetx_core/normalization/normalizer.py

Universal Event Normalizer for DfNetX V10.
Delegates source format detection and maps events to CanonicalEvent schema.
"""
import logging
from typing import Optional, Dict, Callable
from dfnetx_core.normalization.schema import CanonicalEvent
from dfnetx_core.normalization.validator import TelemetryValidator
from dfnetx_core.normalization.plugins import (
    normalize_wazuh,
    normalize_sysmon,
    normalize_suricata,
    normalize_zeek,
    normalize_siem_generic,
    normalize_generic
)

logger = logging.getLogger("dfnetx.normalizer")

class NormalizerRegistry:
    def __init__(self):
        self._plugins: Dict[str, Callable[[dict], CanonicalEvent]] = {}
        self._detectors: Dict[str, Callable[[dict], bool]] = {}

        # Register core defaults
        self.register("wazuh", normalize_wazuh, self._detect_wazuh)
        self.register("suricata", normalize_suricata, self._detect_suricata)
        self.register("sysmon", normalize_sysmon, self._detect_sysmon)
        self.register("zeek", normalize_zeek, self._detect_zeek)
        self.register("siem", normalize_siem_generic, self._detect_siem)

    def register(self, name: str, normalizer: Callable[[dict], CanonicalEvent], detector: Callable[[dict], bool]):
        self._plugins[name] = normalizer
        self._detectors[name] = detector
        logger.info(f"[NormalizerRegistry] Registered normalizer plugin: {name}")

    def detect_source(self, raw: dict) -> str:
        for name, detector in self._detectors.items():
            try:
                if detector(raw):
                    return name
            except Exception as e:
                logger.error(f"[NormalizerRegistry] Detector {name} failed: {e}")
        return "generic"

    def normalize(self, raw: dict, source: str = None) -> CanonicalEvent:
        if not source:
            source = self.detect_source(raw)
        
        normalizer = self._plugins.get(source, normalize_generic)
        try:
            evt = normalizer(raw)
            event_id = TelemetryValidator.extract_event_id(raw)
            if event_id:
                evt.event_id = str(event_id)
            return evt
        except Exception as e:
            logger.error(f"[NormalizerRegistry] Error normalizing {source} event: {e}")
            return CanonicalEvent(raw_event=raw)

    # Core detection functions
    def _detect_wazuh(self, raw: dict) -> bool:
        return "rule" in raw and isinstance(raw["rule"], dict) and ("agent" in raw or "data" in raw or "decoder" in raw)

    def _detect_suricata(self, raw: dict) -> bool:
        return (
            "event_type" in raw
            or "alert" in raw
            or "http" in raw
            or "dns" in raw
            or (isinstance(raw.get("raw"), dict) and "event_type" in raw["raw"])
        )

    def _detect_sysmon(self, raw: dict) -> bool:
        return "System" in raw and "EventData" in raw

    def _detect_zeek(self, raw: dict) -> bool:
        return "_path" in raw or "ts" in raw

    def _detect_siem(self, raw: dict) -> bool:
        return "eventType" in raw or "syslog_severity" in raw


# Singleton registry instance for external configuration
_registry = NormalizerRegistry()

def get_registry() -> NormalizerRegistry:
    return _registry


class EventNormalizer:
    def __init__(self):
        self.registry = get_registry()

    def detect_source(self, raw: dict) -> str:
        return self.registry.detect_source(raw)

    def normalize(self, raw: dict, source: str = None) -> CanonicalEvent:
        return self.registry.normalize(raw, source)
