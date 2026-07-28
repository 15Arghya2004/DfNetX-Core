"""
dfnetx_core/knowledge/playbooks/playbook_store.py

Returns response playbook steps from SKB attack entries.
Delegates to AttackLibraryRegistry — no duplicated data.
"""
from typing import Optional, Dict, Any


class PlaybookStore:
    """
    Retrieves response playbook data from SKB attack entries.
    """

    def __init__(self, registry):
        self._registry = registry

    def get_by_attack_id(self, attack_id: str) -> Optional[Dict[str, Any]]:
        """Return the full playbook dict for a given attack_id."""
        entry = self._registry.get_by_id(attack_id)
        if entry:
            return entry.get("response_playbook")
        return None

    def get_by_technique(self, technique_id: str) -> Optional[Dict[str, Any]]:
        """Return the playbook for a MITRE technique ID."""
        entry = self._registry.get_by_technique(technique_id)
        if entry:
            return entry.get("response_playbook")
        return None

    def get_steps(self, attack_id: str) -> list:
        """Return just the playbook steps list for a given attack_id."""
        pb = self.get_by_attack_id(attack_id)
        if pb:
            return pb.get("steps", [])
        return []
