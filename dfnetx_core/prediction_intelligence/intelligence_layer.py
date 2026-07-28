"""
dfnetx_core/prediction_intelligence/intelligence_layer.py

PredictionIntelligenceLayer — additive enrichment layer above the PredictionEngine.

Architecture:
    PredictionEngine (UNCHANGED) → PredictionIntelligenceLayer → SKB → Dashboard/Explainability

Responsibilities:
    - Enrich predictions with attack knowledge from the SKB
    - Attach MITRE mappings, descriptions, recommendations, playbooks
    - Generate analyst-friendly prediction explanations
    - Link predictions to evidence graph nodes

Never modifies prediction calculations, probabilities, or confidence scores.
"""
import logging
from typing import Dict, Any, List, Optional

from dfnetx_core.knowledge.skb_service import SKBService
from dfnetx_core.prediction_intelligence.reasoning_engine import ReasoningEngine
from dfnetx_core.prediction_intelligence.timeline_enricher import TimelineEnricher
from dfnetx_core.prediction_intelligence.evidence_linker import EvidenceLinker

logger = logging.getLogger("dfnetx.prediction_intelligence")


class PredictionIntelligenceLayer:
    """
    Additive intelligence layer that enriches PredictionEngine output.

    Usage:
        layer = PredictionIntelligenceLayer()
        enriched = layer.enrich(forecast)
        explanation = layer.explain(forecast)

    All methods are read-only from the PredictionEngine perspective.
    The forecast dict is never mutated — a new enriched dict is returned.
    """

    def __init__(self, skb_service: Optional[SKBService] = None):
        self.skb = skb_service or SKBService()
        self.reasoning = ReasoningEngine()
        self.timeline_enricher = TimelineEnricher(self.skb)
        self.evidence_linker = EvidenceLinker()

        logger.info("[PredictionIntelligenceLayer] Initialized.")

    def _get_enrichment(self, forecast: dict) -> Dict[str, Any]:
        """
        Resolve the best available enrichment for a forecast.

        Priority:
          1. Technique ID (e.g. T1046) — most precise
          2. next_attack stage name (e.g. "Reconnaissance") — stage-level fallback
          3. current_stage — last resort
        """
        technique_id = forecast.get("technique", "")

        # Validate technique_id — skip empty / placeholder values
        valid_technique = (
            technique_id
            and technique_id not in ("", "N/A", "Unknown", "unknown")
        )

        if valid_technique:
            enrichment = self.skb.get_enrichment_for_technique(technique_id)
            # If the lookup produced a real entry (attack_id is set), return it
            if enrichment.get("attack_id"):
                return enrichment

        # Fallback 1: enrich by next_attack stage name
        next_attack = forecast.get("next_attack", "")
        if next_attack and next_attack not in ("", "Unknown", "N/A"):
            enrichment = self.skb.get_enrichment_for_stage(next_attack)
            if enrichment.get("attack_id"):
                return enrichment

        # Fallback 2: enrich by current_stage
        current_stage = forecast.get("current_stage", "")
        if current_stage and current_stage not in ("", "Unknown", "N/A"):
            enrichment = self.skb.get_enrichment_for_stage(current_stage)
            if enrichment.get("attack_id"):
                return enrichment

        # Last resort: return empty enrichment keyed by whatever technique_id we have
        return self.skb.get_enrichment_for_technique(technique_id)

    def enrich(self, forecast: dict) -> Dict[str, Any]:
        """
        Enrich a raw forecast with full knowledge base intelligence.

        Parameters
        ----------
        forecast : dict — raw forecast from PredictionEngine/PredictionService

        Returns
        -------
        dict — enriched forecast containing all original fields plus:
               knowledge, explanation, enriched_timeline, evidence_links
        """
        # Get KB enrichment using multi-level fallback
        enrichment = self._get_enrichment(forecast)
        technique_id = forecast.get("technique", "")

        # Build explanation
        explanation = self.reasoning.explain(forecast, enrichment)

        # Build enriched timeline
        enriched_timeline = self.timeline_enricher.enrich(forecast)

        # Link to evidence graph (additive)
        evidence_links = self.evidence_linker.link(forecast, enrichment)

        # Build the enriched output — includes ALL original forecast fields
        enriched = dict(forecast)  # shallow copy of original
        enriched.update({
            # Knowledge Base enrichment
            "attack_name":            enrichment.get("attack_name", forecast.get("next_attack", "")),
            "attack_description":     enrichment.get("description", ""),
            "mitre_technique":        enrichment.get("mitre_technique", technique_id),
            "mitre_tactic":           enrichment.get("mitre_tactic", ""),
            "mitre_tactic_id":        enrichment.get("mitre_tactic_id", ""),
            "severity":               enrichment.get("severity", "medium"),
            "severity_metadata":      enrichment.get("severity_metadata", {}),
            "indicators":             enrichment.get("indicators", []),
            "detection_logic":        enrichment.get("detection_logic", ""),
            "recommended_actions":    enrichment.get("recommended_actions", []),
            "response_playbook":      enrichment.get("response_playbook"),
            "related_techniques":     enrichment.get("related_techniques", []),
            "next_likely_techniques": enrichment.get("next_likely_techniques", []),
            "next_likely_stages":     enrichment.get("next_likely_stages", []),
            "references":             enrichment.get("references", []),
            "category":               enrichment.get("category", ""),
            "tags":                   enrichment.get("tags", []),

            # Prediction explanation
            "explanation":            explanation,

            # Enriched timeline
            "enriched_timeline":      enriched_timeline,

            # Evidence graph links
            "evidence_links":         evidence_links,
        })

        return enriched

    def enrich_batch(self, forecasts: List[dict]) -> List[Dict[str, Any]]:
        """Enrich a list of forecasts."""
        return [self.enrich(f) for f in forecasts]

    def explain(self, forecast: dict) -> Dict[str, Any]:
        """
        Generate explanation only (without full enrichment).
        Lighter-weight for explanation-only endpoints.
        """
        enrichment = self._get_enrichment(forecast)
        return self.reasoning.explain(forecast, enrichment)

    def get_enrichment(self, technique_id: str) -> Dict[str, Any]:
        """Return raw KB enrichment for a technique (for knowledge panel)."""
        return self.skb.get_enrichment_for_technique(technique_id)

    def get_recommendation(self, forecast: dict) -> Dict[str, Any]:
        """
        Return recommendation bundle for a prediction.
        Used by the Recommended Response dashboard widget.
        Uses multi-level fallback to ensure actions are always populated.
        """
        enrichment = self._get_enrichment(forecast)
        return {
            "attack_name":         enrichment.get("attack_name", ""),
            "severity":            enrichment.get("severity", "medium"),
            "recommended_actions": enrichment.get("recommended_actions", []),
            "response_playbook":   enrichment.get("response_playbook"),
            "references":          enrichment.get("references", []),
        }

    def get_attack_progression(self, forecast: dict) -> List[Dict[str, Any]]:
        """
        Build full 14-stage attack progression with completed/current/predicted markers.
        Used by the Attack Progression dashboard widget.
        """
        all_tactics = self.skb.get_all_tactics()
        unique_stages = set(forecast.get("unique_stages", []))
        current_stage = forecast.get("current_stage", "")

        # Determine predicted stages from timeline
        predicted_stages = set()
        timeline = forecast.get("forecast_timeline", [])
        for entry in timeline:
            stage_name = entry if isinstance(entry, str) else entry.get("predicted_stage", "")
            if stage_name:
                predicted_stages.add(stage_name)

        progression = []
        for tactic in all_tactics:
            name = tactic["tactic"]
            if name == current_stage:
                status = "current"
            elif name in unique_stages:
                status = "completed"
            elif name in predicted_stages:
                status = "predicted"
            else:
                status = "pending"

            progression.append({
                "position":    tactic["position"],
                "tactic":      name,
                "tactic_id":   tactic["tactic_id"],
                "description": tactic["description"],
                "status":      status,
            })

        return progression
