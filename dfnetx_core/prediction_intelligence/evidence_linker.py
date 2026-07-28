"""
dfnetx_core/prediction_intelligence/evidence_linker.py

Creates additive evidence graph nodes and edges for prediction intelligence.

Links predictions to Knowledge Base entries in the Evidence Graph.
Never modifies existing graph nodes — only adds new nodes and edges.
"""
import logging
from typing import Dict, Any

logger = logging.getLogger("dfnetx.prediction_intelligence.evidence_linker")


class EvidenceLinker:
    """
    Links prediction intelligence to the Evidence Graph.

    Creates node chain:
      prediction → knowledge_base_entry → mitre_tactic → recommendation

    All operations are additive. No existing nodes are modified.
    """

    def link(self, forecast: dict, enrichment: dict) -> Dict[str, Any]:
        """
        Build evidence graph nodes and edges linking prediction to KB.

        Parameters
        ----------
        forecast   : dict — raw forecast from PredictionService
        enrichment : dict — KB enrichment from SKBService

        Returns
        -------
        dict — { "nodes": [...], "edges": [...] } for graph persistence
        """
        nodes = []
        edges = []

        # Source prediction node (already exists in graph)
        pred_node_id = forecast.get("evidence_node_id", f"node-pred-{forecast.get('source_ip', 'unknown')}")

        # KB entry node
        attack_id = enrichment.get("attack_id")
        if attack_id:
            kb_node_id = f"node-skb-{attack_id}"
            nodes.append({
                "id":   kb_node_id,
                "type": "knowledge_base",
                "label": enrichment.get("attack_name", attack_id),
                "data": {
                    "attack_id":       attack_id,
                    "attack_name":     enrichment.get("attack_name", ""),
                    "mitre_technique": enrichment.get("mitre_technique", ""),
                    "severity":        enrichment.get("severity", "medium"),
                    "category":        enrichment.get("category", ""),
                },
            })
            edges.append({
                "from":  pred_node_id,
                "to":    kb_node_id,
                "label": "enriched_by",
            })

            # MITRE tactic node
            tactic = enrichment.get("mitre_tactic", "")
            tactic_id = enrichment.get("mitre_tactic_id", "")
            if tactic:
                mitre_node_id = f"node-mitre-{tactic_id or tactic.replace(' ', '_')}"
                nodes.append({
                    "id":   mitre_node_id,
                    "type": "mitre_tactic",
                    "label": tactic,
                    "data": {
                        "tactic_id":  tactic_id,
                        "tactic":     tactic,
                        "position":   enrichment.get("mitre_tactic_position", 0),
                    },
                })
                edges.append({
                    "from":  kb_node_id,
                    "to":    mitre_node_id,
                    "label": "maps_to",
                })

            # Recommendation node
            actions = enrichment.get("recommended_actions", [])
            if actions:
                rec_node_id = f"node-rec-{attack_id}"
                nodes.append({
                    "id":   rec_node_id,
                    "type": "recommendation",
                    "label": f"Response: {enrichment.get('attack_name', attack_id)}",
                    "data": {
                        "recommended_actions": actions,
                        "playbook":            enrichment.get("response_playbook"),
                    },
                })
                edges.append({
                    "from":  kb_node_id,
                    "to":    rec_node_id,
                    "label": "recommends",
                })

        # Persist to evidence graph (best-effort — no failures block enrichment)
        if nodes:
            try:
                from dfnetx_core.storage.evidence_graph_store import EvidenceGraphService
                graph_service = EvidenceGraphService()
                graph_service.persist_nodes(nodes)
                graph_service.persist_edges(edges)
                logger.info(
                    "[EvidenceLinker] Persisted %d nodes and %d edges for prediction %s",
                    len(nodes), len(edges), pred_node_id,
                )
            except Exception as e:
                logger.warning("[EvidenceLinker] Failed to persist to evidence graph: %s", e)

        return {"nodes": nodes, "edges": edges}
