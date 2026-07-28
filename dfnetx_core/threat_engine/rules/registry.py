"""
dfnetx_core/threat_engine/rules/registry.py

Registry to manage unified Common Rule Specification (CRS) compiled rules.
"""
import logging
import threading
from typing import Dict, List
from dfnetx_core.threat_engine.rules.compiler import RuleCompilerFactory

logger = logging.getLogger("dfnetx.rules.registry")

class CRSRegistry:
    def __init__(self):
        self._lock = threading.Lock()
        self._active_rules: Dict[str, dict] = {}

    def update_rules(self, raw_rules: Dict[str, dict]):
        compiled_rules = {}
        for rule_id, raw_rule in raw_rules.items():
            try:
                # Deduce format type
                format_type = raw_rule.get("format") or raw_rule.get("metadata", {}).get("format") or "json"
                
                # Check signature markers
                if "suricata" in str(rule_id).lower() or raw_rule.get("source_type") == "suricata":
                    format_type = "suricata"
                elif "wazuh" in str(rule_id).lower() or raw_rule.get("source_type") == "wazuh":
                    format_type = "wazuh"
                elif "sigma" in str(rule_id).lower():
                    format_type = "sigma"

                compiler = RuleCompilerFactory.get_compiler(format_type)
                compiled_rule = compiler.compile(raw_rule)
                compiled_rules[rule_id] = compiled_rule
            except Exception as e:
                logger.error("Failed to compile rule %s: %s", rule_id, e)
                # Fallback to keep raw rule format
                compiled_rules[rule_id] = raw_rule

        with self._lock:
            self._active_rules = compiled_rules
            print(f"[Registry] Atomic Hot Reload completed. Active rules count: {len(self._active_rules)}")

    def get_rule(self, rule_id: str) -> dict:
        with self._lock:
            return self._active_rules.get(rule_id)

    def get_all_rules(self) -> List[dict]:
        with self._lock:
            return list(self._active_rules.values())

    def get_rules_by_category(self, category: str) -> List[dict]:
        with self._lock:
            return [r for r in self._active_rules.values() if r.get("category") == category]

_crs_registry_instance = None
_crs_lock = threading.Lock()

def get_crs_registry() -> CRSRegistry:
    global _crs_registry_instance
    if _crs_registry_instance is None:
        with _crs_lock:
            if _crs_registry_instance is None:
                _crs_registry_instance = CRSRegistry()
    return _crs_registry_instance
