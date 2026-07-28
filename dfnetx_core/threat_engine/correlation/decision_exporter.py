"""
dfnetx_core/threat_engine/correlation/decision_exporter.py

CorrelationDecisionExporter — Additive helper for generating correlation decision rationale trees.
Hooked inside CorrelationBucket.build_incident() without duplicating correlation logic or event emissions.
"""
import logging
from typing import Dict, Any, List

logger = logging.getLogger("dfnetx.correlation.decision_exporter")

class CorrelationDecisionExporter:
    def export_decision_tree(self, key_type: str, key_value: str, chain_id: str, alerts: List[dict], sources_seen: set, max_risk: float, stage: str) -> Dict[str, Any]:
        """
        Builds a rationale tree explaining why multiple alerts were correlated into an incident.
        """
        rule_names = list({a.get("rule_name", "Unknown") for a in alerts})
        sources = sorted(list(sources_seen))
        
        # Check generic log origins if present
        origins = list({
            a.get("generic_origin") or a.get("origin")
            for a in alerts if a.get("generic_origin") or a.get("origin")
        })

        return {
            "correlation_key": f"{key_type}:{key_value}",
            "chain_id": chain_id,
            "promotion_criteria": {
                "multi_source_match": len(sources) >= 2,
                "alert_threshold_met": len(alerts) >= 3,
                "window_seconds": 300
            },
            "sources_evaluated": sources,
            "generic_origins_detected": origins,
            "matched_rules": rule_names,
            "alert_count": len(alerts),
            "max_risk_score": max_risk,
            "stage": stage,
            "explanation": (
                f"Bucket '{key_type}:{key_value}' promoted to incident {chain_id} "
                f"matching {len(alerts)} alerts across sources {sources}."
            )
        }
