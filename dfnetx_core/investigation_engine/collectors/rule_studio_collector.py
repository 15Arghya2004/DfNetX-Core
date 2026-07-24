import os
import json
from dfnetx_core.config.settings import get_settings

class RuleStudioCollector:
    def __init__(self, db_path=None):
        pass

    def search_rules(self, query: str) -> list:
        query = query.lower()
        results = []
        settings = get_settings()
        dirs = [settings.rules_dir, settings.custom_rules_dir]
        for d in dirs:
            if not os.path.exists(d):
                continue
            for filename in os.listdir(d):
                if filename.endswith(".json"):
                    try:
                        with open(os.path.join(d, filename), "r") as f:
                            rule = json.load(f)
                            name = rule.get("name", rule.get("metadata", {}).get("name", "")).lower()
                            rule_id = rule.get("rule_id", rule.get("metadata", {}).get("id", "")).lower()
                            if query in name or query in rule_id:
                                results.append(rule)
                    except Exception:
                        pass
        return results

    def get_rule_by_id(self, rule_id: str) -> dict:
        rule_id = rule_id.lower()
        settings = get_settings()
        dirs = [settings.rules_dir, settings.custom_rules_dir]
        for d in dirs:
            if not os.path.exists(d):
                continue
            for filename in os.listdir(d):
                if filename.endswith(".json"):
                    try:
                        with open(os.path.join(d, filename), "r") as f:
                            rule = json.load(f)
                            rid = rule.get("rule_id", rule.get("metadata", {}).get("id", "")).lower()
                            if rid == rule_id:
                                return rule
                    except Exception:
                        pass
        return None
