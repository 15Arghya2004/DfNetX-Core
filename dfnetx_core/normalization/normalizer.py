"""
dfnetx_core/normalization/normalizer.py

Universal Event Normalizer for DfNetX V10.
Delegates source format detection and maps events to CanonicalEvent schema.
"""
import logging
from typing import Optional
from dfnetx_core.normalization.schema import CanonicalEvent
from dfnetx_core.normalization.plugins import (
    normalize_wazuh,
    normalize_sysmon,
    normalize_suricata,
    normalize_zeek,
    normalize_siem_generic,
    normalize_generic
)

logger = logging.getLogger("dfnetx.normalizer")

class EventNormalizer:
    def __init__(self):
        pass

    def detect_source(self, raw: dict) -> str:
        """Heuristics to detect the source format of a raw event."""
        if "rule" in raw and isinstance(raw["rule"], dict) and ("agent" in raw or "data" in raw or "decoder" in raw):
            return "wazuh"
        if "event_type" in raw and "src_ip" in raw:
            return "suricata"
        if "System" in raw and "EventData" in raw:
            return "sysmon"
        if "_path" in raw or "ts" in raw:
            return "zeek"
        if "eventType" in raw or "syslog_severity" in raw:
            return "siem"
        return "generic"

    def normalize(self, raw: dict, source: str = None) -> CanonicalEvent:
        """
        Normalize a raw event payload into a CanonicalEvent Pydantic model.
        """
        if not source:
            source = self.detect_source(raw)

        try:
            if source == "wazuh":
                return normalize_wazuh(raw)
            elif source == "sysmon":
                return normalize_sysmon(raw)
            elif source == "suricata":
                return normalize_suricata(raw)
            elif source == "zeek":
                return normalize_zeek(raw)
            elif source == "siem":
                return normalize_siem_generic(raw)
            else:
                return normalize_generic(raw)
        except Exception as e:
            logger.error(f"[Normalizer] Error normalizing {source} event: {e}")
            # Return a blank CanonicalEvent with raw_event stored to not drop the event
            return CanonicalEvent(raw_event=raw)
