"""
dfnetx_core/prediction_intelligence/reasoning_engine.py

Builds analyst-friendly prediction explanations.

Reads EXISTING forecast fields and knowledge enrichment to construct
human-readable reasoning blocks. Never performs calculations — purely
descriptive and explanatory.
"""
import logging
from typing import Dict, Any, List

logger = logging.getLogger("dfnetx.prediction_intelligence.reasoning")


class ReasoningEngine:
    """
    Generates analyst-readable prediction explanations.

    Explains WHY a prediction exists by synthesizing:
      - Forecast data (probability, confidence, stages)
      - MITRE kill-chain progression
      - Supporting evidence and correlation
      - Knowledge base context

    Never modifies prediction calculations.
    """

    def explain(self, forecast: dict, enrichment: dict) -> Dict[str, Any]:
        """
        Build a full prediction explanation block.

        Parameters
        ----------
        forecast   : dict — raw forecast from PredictionService
        enrichment : dict — KB enrichment from SKBService

        Returns
        -------
        dict — analyst-facing explanation
        """
        reasons = self._build_reasons(forecast, enrichment)
        mitre_progression = self._build_mitre_progression(forecast)

        return {
            "attack_name":            enrichment.get("attack_name", forecast.get("next_attack", "Unknown")),
            "probability":            forecast.get("probability", 0),
            "confidence":             forecast.get("confidence", 0),
            "current_stage":          forecast.get("current_stage", "Unknown"),
            "predicted_stage":        forecast.get("next_attack", forecast.get("predicted_stage", "Unknown")),
            "reasons":                reasons,
            "supporting_evidence":    forecast.get("supporting_evidence", []),
            "supporting_correlation": forecast.get("validation_sources", []),
            "mitre_progression":      mitre_progression,
            "decision_tree":          forecast.get("decision_tree"),
        }

    def _build_reasons(self, forecast: dict, enrichment: dict) -> List[str]:
        """Construct reason strings from forecast and enrichment context."""
        reasons = []

        # Reason 1: Stage sequence match
        unique_stages = forecast.get("unique_stages", [])
        if len(unique_stages) >= 2:
            reasons.append(
                f"Previous attack sequence ({' → '.join(unique_stages[-3:])}) "
                f"matched known MITRE kill-chain progression."
            )

        # Reason 2: Markov probability
        prob = forecast.get("probability", 0)
        if prob > 0:
            reasons.append(
                f"Markov transition model predicts next stage with {prob}% probability."
            )

        # Reason 3: Confidence boosted by multi-source correlation
        sources = forecast.get("validation_sources", [])
        if len(sources) >= 2:
            reasons.append(
                f"Cross-source correlation validated across {len(sources)} log sources "
                f"({', '.join(str(s) for s in sources)})."
            )

        # Reason 4: Campaign classification
        campaign = forecast.get("campaign", {})
        if isinstance(campaign, dict):
            likely = campaign.get("likely_campaign", "")
            if likely and likely != "Unknown":
                reasons.append(
                    f"Observed pattern matches known '{likely}' campaign profile."
                )

        # Reason 5: Supporting evidence count
        evidence = forecast.get("supporting_evidence", [])
        if evidence:
            reasons.append(
                f"{len(evidence)} supporting evidence node(s) linked to this prediction."
            )

        # Reason 6: KB enrichment available
        if enrichment.get("attack_id"):
            reasons.append(
                f"Knowledge base entry '{enrichment.get('attack_name')}' provides "
                f"validated threat intelligence for this attack pattern."
            )

        # Reason 7: Alert count threshold
        alert_count = forecast.get("alert_count", 0)
        if alert_count >= 5:
            reasons.append(
                f"Attacker has generated {alert_count} alerts, indicating sustained adversary activity."
            )

        if not reasons:
            reasons.append("Prediction generated based on observed attack patterns and statistical model.")

        return reasons

    def _build_mitre_progression(self, forecast: dict) -> List[Dict[str, Any]]:
        """Build an ordered MITRE tactic progression from observed and predicted stages."""
        progression = []

        # Observed stages
        unique_stages = forecast.get("unique_stages", [])
        for stage in unique_stages:
            progression.append({
                "stage":  stage,
                "status": "completed",
            })

        # Current stage
        current = forecast.get("current_stage", "")
        if current and (not progression or progression[-1]["stage"] != current):
            progression.append({
                "stage":  current,
                "status": "current",
            })
        elif progression:
            progression[-1]["status"] = "current"

        # Predicted next stages from forecast_timeline
        timeline = forecast.get("forecast_timeline", [])
        for entry in timeline:
            stage_name = entry if isinstance(entry, str) else entry.get("predicted_stage", "")
            if stage_name and not any(p["stage"] == stage_name for p in progression):
                progression.append({
                    "stage":  stage_name,
                    "status": "predicted",
                })

        return progression
