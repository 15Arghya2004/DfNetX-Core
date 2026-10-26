import re

class EventMatcher:
    def __init__(self):
        pass

    def get_field_value(self, event, field_path):
        """Resolves dotted fields like process.parent.name within a dictionary, resolving raw aliases to canonical paths."""
        if not field_path:
            return None

        # Static mapping of raw telemetry aliases to canonical event paths
        ALIASES = {
            "alert.signature": "threat.signature",
            "alert.category": "threat.category",
            "rule.description": "threat.signature",
            "rule.groups": "threat.category",
            "data.srcip": "source.ip",
            "data.srcport": "source.port",
            "data.dstip": "destination.ip",
            "data.dstport": "destination.port",
            "data.win.eventdata.image": "process.path",
            "data.win.eventdata.commandLine": "process.command_line",
            "data.win.eventdata.targetFilename": "file.path",
            "data.win.eventdata.targetObject": "registry.key",
            "data.win.eventdata.details": "registry.value_data",
            "data.win.eventdata.eventType": "registry.operation",
            "src_ip": "source.ip",
            "src_port": "source.port",
            "dest_ip": "destination.ip",
            "dest_port": "destination.port",
            "source_ip": "source.ip",
            "destination_ip": "destination.ip",
            "affected_host": "source.hostname",
            "username": "user.name",
            "hash_sha256": "process.hash_sha256",
            "hash_md5": "process.hash_md5",
            "user_agent": "http.user_agent",
            "url": "http.uri",
            "uri": "http.uri",
            "rule_id": "rule.id",
            "rule_level": "rule.level",
            "rule_groups": "rule.groups"
        }

        resolved_path = ALIASES.get(field_path, field_path)

        val = event
        for key in resolved_path.split('.'):
            if isinstance(val, dict):
                val = val.get(key)
            else:
                break
        else:
            if val is not None:
                return val

        # Fallback to check raw_event inside canonical event if key isn't in canonical main root
        raw_ev = event.get("raw_event")
        if raw_ev:
            raw_val = raw_ev
            for rkey in field_path.split('.'):
                if isinstance(raw_val, dict):
                    raw_val = raw_val.get(rkey)
                else:
                    return None
            return raw_val

        return None

    def evaluate_condition(self, event, cond):
        """Evaluates a single rule condition against a normalized event."""
        field = cond.get("field")
        operator = cond.get("operator")
        expected_value = cond.get("value")

        val = self.get_field_value(event, field)

        # Handle existence operators first since they don't require the value to be present
        if operator == "exists":
            return val is not None and val != ""
        elif operator == "not_exists":
            return val is None or val == ""

        if val is None:
            return False

        # Convert to string for general operators
        val_str = str(val)

        # regex/regex_match JIT support
        if operator in ["regex", "regex_match"]:
            compiled = cond.get("_compiled_regex")
            if not compiled and expected_value:
                try:
                    compiled = re.compile(str(expected_value), re.IGNORECASE)
                    cond["_compiled_regex"] = compiled
                except Exception:
                    return False
            return bool(compiled.search(val_str)) if compiled else False

        elif operator in ("in", "in_list"):
            indexed = cond.get("_indexed_set")
            if not indexed and isinstance(expected_value, list):
                indexed = {str(x).lower() for x in expected_value}
                cond["_indexed_set"] = indexed
            if indexed:
                return val_str.lower() in indexed
            if isinstance(expected_value, list):
                return val_str.lower() in [str(x).lower() for x in expected_value]
            return val_str.lower() == str(expected_value).lower()

        elif operator in ("not_in", "not_in_list"):
            indexed = cond.get("_indexed_set")
            if not indexed and isinstance(expected_value, list):
                indexed = {str(x).lower() for x in expected_value}
                cond["_indexed_set"] = indexed
            if indexed:
                return val_str.lower() not in indexed
            if isinstance(expected_value, list):
                return val_str.lower() not in [str(x).lower() for x in expected_value]
            return val_str.lower() != str(expected_value).lower()

        elif operator == "cidr":
            try:
                import ipaddress
                net = ipaddress.ip_network(str(expected_value), strict=False)
                ip = ipaddress.ip_address(val_str)
                return ip in net
            except Exception:
                return False

        elif operator == "equals":
            return val_str.lower() == str(expected_value).lower()

        elif operator == "not_equals":
            return val_str.lower() != str(expected_value).lower()

        elif operator == "contains":
            return str(expected_value).lower() in val_str.lower()

        elif operator == "not_contains":
            return str(expected_value).lower() not in val_str.lower()

        elif operator == "starts_with":
            return val_str.lower().startswith(str(expected_value).lower())

        elif operator == "ends_with":
            return val_str.lower().endswith(str(expected_value).lower())

        elif operator == "greater_than":
            try:
                return float(val) > float(expected_value)
            except (ValueError, TypeError):
                return False

        elif operator == "less_than":
            try:
                return float(val) < float(expected_value)
            except (ValueError, TypeError):
                return False

        return False

    def evaluate_rule(self, event, rule):
        """Evaluates detection conditions for a signature rule.

        ``all`` (every item), ``any`` (at least one) and ``none`` (no item) are
        combined with AND. Previously ``any`` was ignored whenever ``all`` was
        present (finding C2b).
        """
        detection = rule.get("conditions", {})
        if not detection:
            return True

        if "all" in detection:
            for cond in detection["all"]:
                if not self.evaluate_condition(event, cond):
                    return False

        if "any" in detection:
            if not any(self.evaluate_condition(event, cond) for cond in detection["any"]):
                return False

        if "none" in detection:
            if any(self.evaluate_condition(event, cond) for cond in detection["none"]):
                return False

        return True
