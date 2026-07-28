"""
dfnetx_core/knowledge/recommendations/recommendation_store.py

Returns recommended actions from SKB attack entries.
Delegates to AttackLibraryRegistry — no duplicated data.
"""
from typing import List, Optional


class RecommendationStore:
    """
    Retrieves recommended actions and response steps from SKB attack entries.
    Pure lookup — all data backed by the AttackLibraryRegistry.
    """

    def __init__(self, registry):
        self._registry = registry

    def get_by_attack_id(self, attack_id: str) -> List[str]:
        """Return recommended_actions list for a given attack_id."""
        entry = self._registry.get_by_id(attack_id)
        if entry:
            return entry.get("recommended_actions", [])
        return []

    def get_by_technique(self, technique_id: str) -> List[str]:
        """Return recommended_actions for a MITRE technique ID."""
        entry = self._registry.get_by_technique(technique_id)
        if entry:
            return entry.get("recommended_actions", [])
        return []

    def get_by_severity(self, severity: str) -> List[dict]:
        """Return all attack entries matching a severity level, with their recommendations."""
        results = []
        for entry in self._registry.list_all():
            if entry.get("severity", "").lower() == severity.lower():
                results.append({
                    "attack_id":           entry.get("attack_id"),
                    "attack_name":         entry.get("attack_name"),
                    "recommended_actions":  entry.get("recommended_actions", []),
                })
        return results
