"""
dfnetx_core/knowledge/mappings/technique_mapping.py

Reverse lookup: MITRE technique ID → SKB attack_id.
Built from AttackLibraryRegistry at init time.
"""
from typing import Optional, List


class TechniqueMapping:
    """
    Maps MITRE technique IDs to SKB attack IDs for fast reverse lookup.
    Also supports mapping stage names to representative techniques.
    """

    def __init__(self, registry):
        self._registry = registry
        self._map = {}       # technique_id → attack_id
        self._stage_map = {} # tactic/stage → [technique_ids]
        self._build()

    def _build(self) -> None:
        for entry in self._registry.list_all():
            tech = entry.get("mitre_technique")
            aid = entry.get("attack_id")
            tactic = entry.get("mitre_tactic")
            if tech and aid:
                self._map[tech] = aid
            if tactic and tech:
                self._stage_map.setdefault(tactic, []).append(tech)

    def get_attack_id(self, technique_id: str) -> Optional[str]:
        """Return SKB attack_id for a technique, or None."""
        return self._map.get(technique_id)

    def get_techniques_for_stage(self, stage: str) -> List[str]:
        """Return all technique IDs mapped to a stage/tactic."""
        return self._stage_map.get(stage, [])

    def has_technique(self, technique_id: str) -> bool:
        """Return True if the technique exists in the mapping."""
        return technique_id in self._map
