"""
dfnetx_core/normalization/validator.py

Validates incoming raw events against mandatory SOC schemas and data constraints.
Ensures garbage data is filtered and routed to Invalid Events Storage.
"""
import re
import ipaddress
import logging
from typing import Dict, Any, Tuple, List

logger = logging.getLogger("dfnetx.validator")

# Basic validation regex patterns
HEX_REGEX = re.compile(r"^[0-9a-fA-F]+$")
HOSTNAME_REGEX = re.compile(r"^[a-zA-Z0-9.\-_]+$")

def is_valid_ip(ip_str: Any) -> bool:
    if not ip_str or not isinstance(ip_str, str):
        return False
    if ip_str.lower() in ("unknown", "n/a", "—", "none", "null", "undefined"):
        return True
    try:
        ipaddress.ip_address(ip_str)
        return True
    except ValueError:
        return False

def is_valid_port(port: Any) -> bool:
    if port is None:
        return True  # Optional field
    try:
        p = int(port)
        return 1 <= p <= 65535
    except (ValueError, TypeError):
        return False

class TelemetryValidator:
    @staticmethod
    def extract_event_id(raw: dict) -> str:
        if not isinstance(raw, dict):
            return None

        event_id = (
            raw.get("event_id")
            or raw.get("id")
            or raw.get("event_hash")
            or raw.get("alert_id")
            or raw.get("flow_id")
        )

        if not event_id and isinstance(raw.get("raw"), dict):
            raw_inner = raw["raw"]
            event_id = (
                raw_inner.get("event_id")
                or raw_inner.get("id")
                or raw_inner.get("flow_id")
            )

        if not event_id and isinstance(raw.get("event"), dict):
            event_wrapper = raw["event"]
            event_id = (
                event_wrapper.get("event_id")
                or event_wrapper.get("id")
                or event_wrapper.get("flow_id")
            )

        return event_id

    @staticmethod
    def validate_event(raw: dict) -> Tuple[bool, List[str]]:
        """
        Validates raw payload for mandatory properties.
        Returns (is_valid, list_of_errors).
        """
        errors = []

        # 1. Mandatory Metadata checks
        conn_val = raw.get("connector") or raw.get("source_type")
        if isinstance(conn_val, str) and conn_val:
            connector = conn_val
        elif "rule" in raw and isinstance(raw["rule"], dict):
            connector = "wazuh"
        elif "event_type" in raw and ("src_ip" in raw or "source" in raw or "http" in raw):
            connector = "suricata"
        else:
            connector = "generic"

        # Event ID
        event_id = TelemetryValidator.extract_event_id(raw)
        if not event_id:
            import hashlib, json
            event_id = f"evt-{hashlib.sha256(json.dumps(raw, default=str).encode()).hexdigest()[:12]}"

        raw["event_id"] = event_id

        # Timestamp
        timestamp = raw.get("timestamp") or raw.get("ts") or raw.get("@timestamp")
        if not timestamp:
            errors.append("Missing mandatory 'timestamp' field.")

        # Severity check (should not be empty if present)
        severity = raw.get("severity") or raw.get("alert", {}).get("severity") or raw.get("rule", {}).get("level")
        if severity is None:
            errors.append("Missing mandatory 'severity' field.")

        # 2. Schema Specifics (e.g. IPs and ports)
        src_ip = raw.get("src_ip") or raw.get("source_ip") or raw.get("source", {}).get("ip") or raw.get("agent", {}).get("ip")
        dest_ip = raw.get("dest_ip") or raw.get("destination_ip") or raw.get("destination", {}).get("ip")
        
        # If IPs are present, they must be formatted correctly
        if src_ip and not is_valid_ip(src_ip):
            errors.append(f"Invalid Source IP format: {src_ip}")
        if dest_ip and not is_valid_ip(dest_ip):
            errors.append(f"Invalid Destination IP format: {dest_ip}")

        # Ports
        src_port = raw.get("src_port") or raw.get("source_port") or raw.get("source", {}).get("port")
        dest_port = raw.get("dest_port") or raw.get("destination_port") or raw.get("destination", {}).get("port")
        
        if src_port and not is_valid_port(src_port):
            errors.append(f"Invalid Source Port: {src_port}")
        if dest_port and not is_valid_port(dest_port):
            errors.append(f"Invalid Destination Port: {dest_port}")

        # Hostname validation
        hostname = raw.get("hostname") or raw.get("host", {}).get("hostname")
        if hostname and not HOSTNAME_REGEX.match(str(hostname)):
            errors.append(f"Invalid Hostname characters: {hostname}")

        return len(errors) == 0, errors
