"""
dfnetx_core/knowledge/attack_library/registry.py

Loads all attack library JSON entries from the entries/ directory.
Returns a unified dict keyed by attack_id.
"""
import json
import logging
import os
from typing import Dict, List, Optional

logger = logging.getLogger("dfnetx.knowledge.registry")

_ENTRIES_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "entries")


class AttackLibraryRegistry:
    """
    Loads and indexes all SKB attack entries from the entries/ directory.

    The registry is loaded once and cached in memory.
    Provides lookup by attack_id, technique ID, and tactic name.
    """

    def __init__(self):
        self._by_id: Dict[str, dict] = {}
        self._by_technique: Dict[str, str] = {}    # technique_id → attack_id
        self._by_tactic: Dict[str, List[str]] = {} # tactic_name  → [attack_ids]
        self._load()

    def _load(self) -> None:
        """Load all JSON files from the entries/ directory."""
        if not os.path.isdir(_ENTRIES_DIR):
            logger.warning("[AttackLibraryRegistry] entries/ dir not found: %s", _ENTRIES_DIR)
            return

        for fname in os.listdir(_ENTRIES_DIR):
            if not fname.endswith(".json"):
                continue
            fpath = os.path.join(_ENTRIES_DIR, fname)
            try:
                with open(fpath, "r", encoding="utf-8") as f:
                    entries = json.load(f)
                if isinstance(entries, list):
                    for entry in entries:
                        self._index_entry(entry)
                elif isinstance(entries, dict):
                    self._index_entry(entries)
            except Exception as e:
                logger.error("[AttackLibraryRegistry] Failed to load %s: %s", fname, e)

        logger.info(
            "[AttackLibraryRegistry] Loaded %d attack entries, %d techniques indexed.",
            len(self._by_id),
            len(self._by_technique),
        )

    def _index_entry(self, entry: dict) -> None:
        """Index a single attack entry."""
        attack_id = entry.get("attack_id")
        if not attack_id:
            return

        self._by_id[attack_id] = entry

        technique = entry.get("mitre_technique")
        if technique:
            self._by_technique[technique] = attack_id

        tactic = entry.get("mitre_tactic")
        if tactic:
            self._by_tactic.setdefault(tactic, []).append(attack_id)

    # ── Public API ────────────────────────────────────────────────────────────

    def get_by_id(self, attack_id: str) -> Optional[dict]:
        """Return full entry for a given attack_id, or None."""
        return self._by_id.get(attack_id)

    def get_by_technique(self, technique_id: str) -> Optional[dict]:
        """Return full entry for a given MITRE technique ID, or None."""
        aid = self._by_technique.get(technique_id)
        if aid:
            return self._by_id.get(aid)
        return None

    def get_by_tactic(self, tactic_name: str) -> List[dict]:
        """Return all entries associated with a given MITRE tactic name."""
        ids = self._by_tactic.get(tactic_name, [])
        return [self._by_id[i] for i in ids if i in self._by_id]

    def list_all(self) -> List[dict]:
        """Return all attack entries."""
        return list(self._by_id.values())

    def list_ids(self) -> List[str]:
        """Return all attack IDs."""
        return list(self._by_id.keys())

    def list_summaries(self) -> List[dict]:
        """Return lightweight summary dicts for all entries (for listing endpoints)."""
        return [
            {
                "attack_id":        e.get("attack_id"),
                "attack_name":      e.get("attack_name"),
                "mitre_technique":  e.get("mitre_technique"),
                "mitre_tactic":     e.get("mitre_tactic"),
                "severity":         e.get("severity"),
                "category":         e.get("category"),
                "tags":             e.get("tags", []),
            }
            for e in self._by_id.values()
        ]
