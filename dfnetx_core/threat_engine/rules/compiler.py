"""
dfnetx_core/threat_engine/rules/compiler.py

CRSCompiler interface and drivers translating rule parameters to Common Rule Specification.
"""
from abc import ABC, abstractmethod
import logging

logger = logging.getLogger("dfnetx.rules.compiler")

class CRSCompiler(ABC):
    @abstractmethod
    def compile(self, raw_rule: dict) -> dict:
        """Translates a raw rule format into a standardized CRS rule dictionary."""
        pass

class JSONCompiler(CRSCompiler):
    def compile(self, raw_rule: dict) -> dict:
        # Standard json format: we map fields dynamically
        crs_rule = raw_rule.copy()
        # Ensure standard keys are elevated
        if "metadata" in crs_rule:
            meta = crs_rule["metadata"]
            crs_rule["rule_id"] = meta.get("id", crs_rule.get("rule_id"))
            crs_rule["rule_name"] = meta.get("name", crs_rule.get("rule_name"))
            crs_rule["category"] = meta.get("threat_category", crs_rule.get("category"))
            crs_rule["severity"] = crs_rule.get("threat_scoring", {}).get("base_severity", crs_rule.get("severity", "medium"))
            crs_rule["confidence"] = crs_rule.get("threat_scoring", {}).get("confidence", crs_rule.get("confidence", 70))
            crs_rule["conditions"] = crs_rule.get("detection", {}).get("conditions", crs_rule.get("conditions", {}))
        return crs_rule

class SuricataCompiler(CRSCompiler):
    def compile(self, raw_rule: dict) -> dict:
        # Translates a Suricata signature alert rules into a CRS structure
        crs_rule = raw_rule.copy()
        crs_rule["rule_name"] = crs_rule.get("rule_name") or f"Suricata Matcher {crs_rule.get('rule_id')}"
        crs_rule["category"] = crs_rule.get("category") or "Network Intrusion"
        
        # Translate sensor-specific conditions (like alert.signature or alert.category)
        # to their canonical equivalents: threat.signature or threat.category
        if "conditions" in crs_rule:
            conds = crs_rule["conditions"]
            for cond_group in ["all", "any"]:
                if cond_group in conds:
                    for cond in conds[cond_group]:
                        field = cond.get("field")
                        if field == "alert.signature":
                            cond["field"] = "threat.signature"
                        elif field == "alert.category":
                            cond["field"] = "threat.category"
        return crs_rule

class WazuhCompiler(CRSCompiler):
    def compile(self, raw_rule: dict) -> dict:
        # Translates a Wazuh manager rule format into a CRS structure
        crs_rule = raw_rule.copy()
        crs_rule["rule_name"] = crs_rule.get("rule_name") or f"Wazuh Matcher {crs_rule.get('rule_id')}"
        crs_rule["category"] = crs_rule.get("category") or "Endpoint Log Match"
        
        if "conditions" in crs_rule:
            conds = crs_rule["conditions"]
            for cond_group in ["all", "any"]:
                if cond_group in conds:
                    for cond in conds[cond_group]:
                        field = cond.get("field")
                        if field == "rule.groups":
                            cond["field"] = "threat.category"
                        elif field == "rule.description":
                            cond["field"] = "threat.signature"
        return crs_rule

class SigmaCompiler(CRSCompiler):
    def compile(self, raw_rule: dict) -> dict:
        # Translates generic Sigma signature rules to CRS format
        crs_rule = raw_rule.copy()
        crs_rule["rule_name"] = crs_rule.get("rule_name") or crs_rule.get("title") or f"Sigma Matcher {crs_rule.get('rule_id')}"
        crs_rule["category"] = crs_rule.get("category") or crs_rule.get("logsource", {}).get("category", "Endpoint Event")
        
        if "conditions" in crs_rule:
            conds = crs_rule["conditions"]
            for cond_group in ["all", "any"]:
                if cond_group in conds:
                    for cond in conds[cond_group]:
                        field = cond.get("field")
                        # Translate standard Sigma tags to canonical representations
                        if field == "CommandLine":
                            cond["field"] = "process.command_line"
                        elif field == "Image":
                            cond["field"] = "process.path"
                        elif field == "TargetFilename":
                            cond["field"] = "file.path"
        return crs_rule

class YARACompiler(CRSCompiler):
    def compile(self, raw_rule: dict) -> dict:
        # Yara specifications mapping wrapper
        crs_rule = raw_rule.copy()
        crs_rule["category"] = crs_rule.get("category") or "Binary Malware Signature"
        return crs_rule

class PythonRuleCompiler(CRSCompiler):
    def compile(self, raw_rule: dict) -> dict:
        # Wrapper interface for complex Python-based threat rules
        crs_rule = raw_rule.copy()
        return crs_rule

class RuleCompilerFactory:
    @staticmethod
    def get_compiler(format_type: str) -> CRSCompiler:
        fmt = str(format_type).lower()
        if fmt == "suricata":
            return SuricataCompiler()
        elif fmt == "wazuh":
            return WazuhCompiler()
        elif fmt == "sigma":
            return SigmaCompiler()
        elif fmt == "yara":
            return YARACompiler()
        elif fmt == "python":
            return PythonRuleCompiler()
        else:
            return JSONCompiler()
