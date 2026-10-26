import hashlib

from dfnetx_core.threat_engine.detection.matcher import EventMatcher

class RDFExecutor:
    MAX_KEY_PART = 128

    def __init__(self, threshold_engine=None, sequence_engine=None, attack_chain_engine=None):
        self.matcher = EventMatcher()
        self.threshold_engine = threshold_engine
        self.sequence_engine = sequence_engine
        self.attack_chain_engine = attack_chain_engine

    def evaluate_signature_rule(self, event, rule):
        """Evaluates a single signature rule using the matcher. Handles nested AND/OR logic."""
        detection = rule.get("detection", {}) or rule.get("conditions", {})
        if not detection:
            return True
            
        # Standardize nested structure if "conditions" is inside "detection"
        if "conditions" in detection:
            conds = detection["conditions"]
        else:
            conds = detection

        return self.evaluate_condition_block(event, conds)

    def evaluate_condition_block(self, event, block):
        """Recursively evaluates nested logical condition blocks.

        Semantics (all keys optional, combined with AND):
          all  - every item must hold
          any  - at least one item must hold
          none - no item may hold (exclusions / allow-lists)
        Previously a block containing both ``all`` and ``any`` returned after
        ``all`` and silently ignored ``any`` (finding C2b).
        """
        if not isinstance(block, dict):
            return False

        if "all" in block:
            for cond in block["all"]:
                if not self.evaluate_sub_condition(event, cond):
                    return False

        if "any" in block:
            if not any(self.evaluate_sub_condition(event, cond) for cond in block["any"]):
                return False

        if "none" in block:
            if any(self.evaluate_sub_condition(event, cond) for cond in block["none"]):
                return False

        return True

    def evaluate_sub_condition(self, event, cond):
        """Evaluates an item in a condition list, which can be a single condition or a nested block."""
        if "all" in cond or "any" in cond or "none" in cond:
            return self.evaluate_condition_block(event, cond)
        return self.matcher.evaluate_condition(event, cond)

    def execute_rule(self, event, rule, active_session_callback=None):
        """
        Executes an RDF rule against a normalized event.
        Routes to stateful correlation engines if rule mode is 'correlation'.
        """
        mode = rule.get("mode") or rule.get("detection", {}).get("mode", "single_event")
        # A rule that declares thresholds is stateful even when "mode" is omitted;
        # before, its thresholds were silently ignored (root cause of finding C2).
        has_threshold = bool(rule.get("thresholds") or (rule.get("correlation") or {}).get("threshold"))
        if has_threshold and mode == "single_event":
            mode = "correlation"

        # Single event match
        if mode in ["single_event", "behavioral"]:
            if self.evaluate_signature_rule(event, rule):
                return True, [event]
            return False, []

        # Stateful correlation match
        elif mode == "correlation":
            # Match baseline conditions first before updating state
            if not self.evaluate_signature_rule(event, rule):
                return False, []

            detection = rule.get("detection", {}) or rule
            corr = detection.get("correlation", {}) or rule.get("correlation", {}) or {}
            group_by = (rule.get("thresholds") or {}).get("group_by") or corr.get("group_by", [])

            # Resolve grouping session keys
            key_parts = []
            missing = 0
            for field in group_by:
                val = self.matcher.get_field_value(event, field)
                if val is None or val == "":
                    missing += 1
                    key_parts.append("unknown")
                else:
                    part = str(val)
                    if len(part) > self.MAX_KEY_PART:
                        # e.g. a command line: keep state keys small and bounded
                        part = "h:" + hashlib.sha256(part.encode("utf-8", "replace")).hexdigest()[:24]
                    key_parts.append(part)
            # If every group_by field is missing, do not pool the event into one shared
            # "unknown" bucket: that aggregates unrelated entities (false positives) and
            # lets one entity's cooldown mask another's (false negatives).
            if group_by and missing == len(group_by):
                if self.threshold_engine is not None and hasattr(self.threshold_engine, "record_skip"):
                    self.threshold_engine.record_skip()
                return False, []
            session_key = "|".join(key_parts) if group_by else "*"

            # Route to threshold engine
            if has_threshold:
                if self.threshold_engine:
                    triggered, matched_events = self.threshold_engine.process_event(event, rule, self.matcher, session_key)
                    if triggered:
                        return True, matched_events
                return False, []

            # Route to sequence engine
            elif "sequence" in corr or "sequence" in rule:
                if self.sequence_engine:
                    triggered, matched_events = self.sequence_engine.process_event(event, rule, self.matcher, session_key)
                    if triggered:
                        return True, matched_events
                return False, []

        return False, []
