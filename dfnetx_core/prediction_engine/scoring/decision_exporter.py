"""
dfnetx_core/prediction_engine/scoring/decision_exporter.py

PredictionDecisionExporter — Additive helper for exporting Markov prediction decision trees.
Does NOT alter core Markov predictions or probability scoring.
"""
import logging
from typing import Dict, Any

logger = logging.getLogger("dfnetx.prediction.decision_exporter")

class PredictionDecisionExporter:
    def export_decision_tree(self, path, next_attack_result: dict, compromise_result: dict, escalation_result: dict) -> Dict[str, Any]:
        """
        Exports a structured decision rationale tree explaining forecast probability and confidence.
        """
        current_stage = path.get_latest_stage()
        next_attack = next_attack_result.get("next_attack", "Unknown")
        prob = next_attack_result.get("probability", 0)
        conf = next_attack_result.get("confidence", 0)

        return {
            "source_ip": path.source_ip,
            "current_stage": current_stage,
            "predicted_next_stage": next_attack,
            "reasoning": {
                "markov_probability": prob,
                "confidence_score": conf,
                "unique_stages_observed": path.get_unique_stages(),
                "total_alerts_tracked": path.alert_count,
                "alternatives_evaluated": next_attack_result.get("top_alternatives", [])
            },
            "compromise_risk": compromise_result.get("risk", "low"),
            "escalation_probability": escalation_result.get("probability", 0),
            "explanation_summary": (
                f"Predicted progression from '{current_stage}' to '{next_attack}' "
                f"with {prob}% probability based on {path.alert_count} alert observations."
            )
        }
