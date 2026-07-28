"""
dfnetx_core/prediction_intelligence/timeline_enricher.py

Adds Knowledge Base context to forecast timeline entries.
Maps each timeline stage to KB tactic description and attack metadata.
"""
import logging
from typing import Dict, Any, List

logger = logging.getLogger("dfnetx.prediction_intelligence.timeline")


class TimelineEnricher:
    """
    Enriches prediction timeline entries with Knowledge Base context.

    Takes raw forecast_timeline from PredictionService and attaches
    tactic descriptions, severity, and KB metadata to each stage.
    """

    def __init__(self, skb_service):
        self._skb = skb_service

    def enrich(self, forecast: dict) -> List[Dict[str, Any]]:
        """
        Enrich the forecast_timeline with KB metadata.

        Parameters
        ----------
        forecast : dict — raw forecast from PredictionService

        Returns
        -------
        list of enriched timeline dicts
        """
        raw_timeline = forecast.get("forecast_timeline", [])
        current_stage = forecast.get("current_stage", "")
        unique_stages = forecast.get("unique_stages", [])

        enriched = []

        # Step 0: Current incident (always first)
        enriched.append(self._build_stage_entry(
            stage=current_stage,
            status="current",
            step=0,
        ))

        # Predicted stages from timeline
        for idx, entry in enumerate(raw_timeline):
            stage_name = entry if isinstance(entry, str) else entry.get("predicted_stage", "")
            if not stage_name:
                continue

            enriched.append(self._build_stage_entry(
                stage=stage_name,
                status="predicted",
                step=idx + 1,
            ))

        return enriched

    def _build_stage_entry(self, stage: str, status: str, step: int) -> Dict[str, Any]:
        """Build a single enriched timeline entry."""
        enrichment = self._skb.get_enrichment_for_stage(stage)
        return {
            "step":                   step,
            "stage":                  stage,
            "status":                 status,
            "mitre_tactic_id":        enrichment.get("mitre_tactic_id", ""),
            "mitre_tactic_position":  enrichment.get("mitre_tactic_position", 0),
            "description":            enrichment.get("mitre_tactic_description", ""),
            "attack_name":            enrichment.get("attack_name", ""),
            "severity":               enrichment.get("severity", "medium"),
            "recommended_actions":    enrichment.get("recommended_actions", [])[:3],
        }
