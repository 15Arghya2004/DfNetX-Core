"""
dfnetx_core/knowledge/skb_service.py

SKBService — DfNetX Knowledge Base central lookup service.

Provides a unified interface for all knowledge queries.
Delegates to sub-stores (AttackLibraryRegistry, TacticIndex,
RecommendationStore, PlaybookStore, ReferenceStore, SeverityClassifier,
TechniqueMapping).

This is a read-only service. The knowledge base is NOT runtime storage.
"""
import logging
from typing import Dict, Any, List, Optional

from dfnetx_core.knowledge.attack_library.registry import AttackLibraryRegistry
from dfnetx_core.knowledge.mitre.tactic_index import TacticIndex
from dfnetx_core.knowledge.recommendations.recommendation_store import RecommendationStore
from dfnetx_core.knowledge.playbooks.playbook_store import PlaybookStore
from dfnetx_core.knowledge.references.reference_store import ReferenceStore
from dfnetx_core.knowledge.severity.severity_classifier import SeverityClassifier
from dfnetx_core.knowledge.mappings.technique_mapping import TechniqueMapping

logger = logging.getLogger("dfnetx.knowledge.skb")


class SKBService:
    """
    Central read-only DfNetX Knowledge Base service.

    Initializes all sub-stores once and provides unified lookup methods.
    Thread-safe (all reads, no writes).
    """

    def __init__(self):
        self.registry        = AttackLibraryRegistry()
        self.tactic_index    = TacticIndex()
        self.recommendations = RecommendationStore(self.registry)
        self.playbooks       = PlaybookStore(self.registry)
        self.references      = ReferenceStore(self.registry)
        self.severity        = SeverityClassifier()
        self.technique_map   = TechniqueMapping(self.registry)

        logger.info("[SKBService] Initialized with %d attack entries.", len(self.registry.list_ids()))

    # ── Attack Lookup ─────────────────────────────────────────────────────────

    def get_attack(self, attack_id: str) -> Optional[Dict[str, Any]]:
        """Return full attack entry by attack_id."""
        return self.registry.get_by_id(attack_id)

    def find_by_technique(self, technique_id: str) -> Optional[Dict[str, Any]]:
        """Return full attack entry matching a MITRE technique ID."""
        return self.registry.get_by_technique(technique_id)

    def find_by_stage(self, tactic_name: str) -> List[Dict[str, Any]]:
        """Return all attack entries associated with a MITRE tactic/stage."""
        return self.registry.get_by_tactic(tactic_name)

    def list_attacks(self) -> List[str]:
        """Return all attack IDs."""
        return self.registry.list_ids()

    def list_summaries(self) -> List[Dict[str, Any]]:
        """Return lightweight summaries of all attack entries."""
        return self.registry.list_summaries()

    # ── Knowledge Enrichment ──────────────────────────────────────────────────

    def get_enrichment_for_technique(self, technique_id: str) -> Dict[str, Any]:
        """
        Return a full enrichment bundle for a given technique ID.

        Includes: attack metadata, recommendations, playbook, references,
                  severity metadata, MITRE tactic info.

        This is the primary method used by the Prediction Intelligence Layer.
        """
        entry = self.registry.get_by_technique(technique_id)
        if not entry:
            return self._empty_enrichment(technique_id)

        tactic = entry.get("mitre_tactic", "")
        return {
            "attack_id":              entry.get("attack_id"),
            "attack_name":            entry.get("attack_name"),
            "mitre_technique":        entry.get("mitre_technique"),
            "mitre_tactic":           tactic,
            "mitre_tactic_id":        self.tactic_index.get_tactic_id(tactic),
            "mitre_tactic_position":  self.tactic_index.get_tactic_position(tactic),
            "mitre_tactic_description": self.tactic_index.get_description(tactic),
            "description":            entry.get("description", ""),
            "severity":               entry.get("severity", "medium"),
            "severity_metadata":      self.severity.get_metadata(entry.get("severity", "medium")),
            "indicators":             entry.get("indicators", []),
            "detection_logic":        entry.get("detection_logic", ""),
            "recommended_actions":    entry.get("recommended_actions", []),
            "response_playbook":      entry.get("response_playbook"),
            "related_techniques":     entry.get("related_techniques", []),
            "next_likely_techniques": entry.get("next_likely_techniques", []),
            "next_likely_stages":     entry.get("next_likely_stages", []),
            "references":             entry.get("references", []),
            "category":               entry.get("category", ""),
            "tags":                   entry.get("tags", []),
        }

    def get_enrichment_for_stage(self, tactic_name: str) -> Dict[str, Any]:
        """
        Return enrichment for a tactic/stage name.
        Returns data from the first matching entry for the tactic.
        """
        entries = self.registry.get_by_tactic(tactic_name)
        if entries:
            return self.get_enrichment_for_technique(entries[0].get("mitre_technique", ""))
        return self._empty_enrichment_for_stage(tactic_name)

    # ── MITRE Tactic Queries ──────────────────────────────────────────────────

    def get_all_tactics(self) -> List[Dict[str, Any]]:
        """Return all 14 MITRE tactics in kill-chain order with metadata."""
        return self.tactic_index.get_all_tactics()

    def get_tactic_description(self, tactic: str) -> str:
        """Return description for a tactic name."""
        return self.tactic_index.get_description(tactic)

    def get_next_tactic(self, current: str) -> Optional[str]:
        """Return the next tactic in kill-chain order."""
        return self.tactic_index.get_next_tactic(current)

    # ── Private helpers ───────────────────────────────────────────────────────

    def _empty_enrichment(self, technique_id: str) -> Dict[str, Any]:
        """Return a blank enrichment dict when no KB entry is found."""
        return {
            "attack_id":              None,
            "attack_name":            f"Unknown ({technique_id})",
            "mitre_technique":        technique_id,
            "mitre_tactic":           "",
            "mitre_tactic_id":        "",
            "mitre_tactic_position":  0,
            "mitre_tactic_description": "",
            "description":            "No knowledge base entry available for this technique.",
            "severity":               "medium",
            "severity_metadata":      self.severity.get_metadata("medium"),
            "indicators":             [],
            "detection_logic":        "",
            "recommended_actions":    [],
            "response_playbook":      None,
            "related_techniques":     [],
            "next_likely_techniques": [],
            "next_likely_stages":     [],
            "references":             [],
            "category":               "",
            "tags":                   [],
        }

    def _empty_enrichment_for_stage(self, tactic_name: str) -> Dict[str, Any]:
        """Return enrichment using tactic metadata only when no attack entry exists."""
        return {
            "attack_id":              None,
            "attack_name":            tactic_name,
            "mitre_technique":        "",
            "mitre_tactic":           tactic_name,
            "mitre_tactic_id":        self.tactic_index.get_tactic_id(tactic_name) or "",
            "mitre_tactic_position":  self.tactic_index.get_tactic_position(tactic_name),
            "mitre_tactic_description": self.tactic_index.get_description(tactic_name),
            "description":            self.tactic_index.get_description(tactic_name),
            "severity":               "medium",
            "severity_metadata":      self.severity.get_metadata("medium"),
            "indicators":             [],
            "detection_logic":        "",
            "recommended_actions":    [],
            "response_playbook":      None,
            "related_techniques":     [],
            "next_likely_techniques": [],
            "next_likely_stages":     [],
            "references":             [],
            "category":               "",
            "tags":                   [],
        }
