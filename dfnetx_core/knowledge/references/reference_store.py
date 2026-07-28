"""
dfnetx_core/knowledge/references/reference_store.py

Returns external references (URLs, CVEs) per attack_id from SKB entries.
"""
from typing import List


class ReferenceStore:
    """Retrieves references and external links from SKB attack entries."""

    def __init__(self, registry):
        self._registry = registry

    def get_by_attack_id(self, attack_id: str) -> List[str]:
        """Return references list for a given attack_id."""
        entry = self._registry.get_by_id(attack_id)
        if entry:
            return entry.get("references", [])
        return []

    def get_by_technique(self, technique_id: str) -> List[str]:
        """Return references for a MITRE technique ID."""
        entry = self._registry.get_by_technique(technique_id)
        if entry:
            return entry.get("references", [])
        return []
