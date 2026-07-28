"""
dfnetx_core/api/explainability_routes.py

REST API router for DfNetX V10 Explainability, Decision Trees, and Evidence Lineage.
"""
from fastapi import APIRouter, Request, HTTPException
from typing import Dict, Any, List, Optional

router = APIRouter(prefix="/api/v1/explainability", tags=["Explainability"])

@router.get(
    "/incident/{incident_id}/tree",
    summary="Get Decision Tree Rationale for an Incident",
    description="Returns correlation and prediction decision rationale trees for the specified incident."
)
async def get_incident_decision_tree(request: Request, incident_id: str):
    invest_engine = getattr(request.app.state.engines, "investigation", None)
    if not invest_engine:
        raise HTTPException(status_code=503, detail="Investigation engine offline")

    incident = invest_engine.get_incident(incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    report_data = incident.get("report_data", {})
    if isinstance(report_data, str):
        import json
        try: report_data = json.loads(report_data)
        except Exception: report_data = {}

    correlation = report_data.get("correlation_explanation", {})
    prediction = report_data.get("prediction_explanation", {})
    threat_forecast = report_data.get("threat_forecast", {})

    generic_origins = report_data.get("sources_map", {}).get("generic_origins")
    if not generic_origins:
        generic_origins = report_data.get("sources_map", {}).get("sources_list", [])

    return {
        "incident_id": incident_id,
        "correlation_decision": correlation,
        "prediction_decision": prediction,
        "threat_forecast": threat_forecast,
        "generic_origins": generic_origins
    }

@router.get(
    "/incident/{incident_id}/lineage",
    summary="Get Evidence Lineage Subgraph for an Incident",
    description="Returns the parent-child evidence lineage nodes and edges for the specified incident."
)
async def get_incident_lineage(request: Request, incident_id: str, depth: int = 5):
    from dfnetx_core.storage.evidence_graph_store import EvidenceGraphService
    graph_service = EvidenceGraphService()

    subgraph = graph_service.get_subgraph(incident_id, depth=depth)
    if not subgraph.get("nodes"):
        # Fallback to building lineage graph dynamically
        invest_engine = getattr(request.app.state.engines, "investigation", None)
        if invest_engine:
            incident = invest_engine.get_incident(incident_id)
            if incident:
                report_data = incident.get("report_data", {})
                if isinstance(report_data, str):
                    import json
                    try: report_data = json.loads(report_data)
                    except Exception: report_data = {}

                source_ip = incident.get("source_ip", "unknown")
                threat_findings = report_data.get("threat_findings", [])
                subgraph = graph_service.build_and_persist(source_ip, threat_findings, incident_id=incident_id)

    return {
        "incident_id": incident_id,
        "nodes": subgraph.get("nodes", []),
        "edges": subgraph.get("edges", [])
    }


@router.get(
    "/incident/{incident_id}/lineage/validate",
    summary="Validate Evidence Lineage Graph Integrity",
    description="Validates persisted evidence lineage node hashes for the specified incident root."
)
async def validate_incident_lineage(request: Request, incident_id: str, depth: int = 5):
    from dfnetx_core.storage.evidence_graph_store import EvidenceGraphService
    graph_service = EvidenceGraphService()

    # Collect all node IDs reachable from the incident root
    subgraph = graph_service.get_subgraph(incident_id, depth=depth)
    node_ids = [node.get("id") for node in subgraph.get("nodes", []) if node.get("id")]
    validation = graph_service.validate_subgraph_integrity(node_ids=node_ids)

    return {
        "incident_id": incident_id,
        "checked_nodes": validation.get("checked", 0),
        "valid": validation.get("valid", False),
        "invalid_nodes": validation.get("invalid_nodes", []),
        "graph_depth": depth
    }


# ── Prediction Explainability (additive) ─────────────────────────────────────

@router.get(
    "/prediction/{source_ip}",
    summary="Get full prediction explainability for an attacker IP",
    description=(
        "Returns comprehensive prediction explainability including reasoning, "
        "knowledge base data, evidence links, MITRE mapping, recommended actions, "
        "and response playbook. No duplicated logic — delegates to "
        "PredictionIntelligenceLayer and SKBService."
    ),
)
async def get_prediction_explainability(request: Request, source_ip: str):
    # Get raw forecast from PredictionEngine (unchanged)
    pred_engine = getattr(request.app.state.engines, "prediction", None)
    if not pred_engine:
        raise HTTPException(status_code=503, detail="Prediction engine offline")

    forecast = pred_engine.get_forecast_for_ip(source_ip)
    if not forecast:
        raise HTTPException(status_code=404, detail=f"No forecast found for IP '{source_ip}'")

    # Get enrichment from PredictionIntelligenceLayer
    from dfnetx_core.prediction_intelligence.intelligence_layer import PredictionIntelligenceLayer
    intel = getattr(request.app.state.engines, "intelligence", None)
    if intel is None:
        intel = PredictionIntelligenceLayer()
        request.app.state.engines.intelligence = intel

    enriched = intel.enrich(forecast)

    return {
        "source_ip":            source_ip,
        "prediction_reasoning": enriched.get("explanation", {}),
        "knowledge_base":       {
            "attack_id":          enriched.get("attack_name", ""),
            "attack_description": enriched.get("attack_description", ""),
            "indicators":         enriched.get("indicators", []),
            "detection_logic":    enriched.get("detection_logic", ""),
            "category":           enriched.get("category", ""),
            "tags":               enriched.get("tags", []),
        },
        "evidence_links":       enriched.get("evidence_links", {}),
        "mitre_mapping":        {
            "technique":          enriched.get("mitre_technique", ""),
            "tactic":             enriched.get("mitre_tactic", ""),
            "tactic_id":          enriched.get("mitre_tactic_id", ""),
            "related_techniques": enriched.get("related_techniques", []),
        },
        "recommended_actions":  enriched.get("recommended_actions", []),
        "response_playbook":    enriched.get("response_playbook"),
        "references":           enriched.get("references", []),
        "severity":             enriched.get("severity", "medium"),
        "severity_metadata":    enriched.get("severity_metadata", {}),
    }

