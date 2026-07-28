"""
dfnetx_core/api/knowledge_routes.py

REST API router for the DfNetX Knowledge Base (SKB).
Read-only endpoints for attack library, tactics, and knowledge lookups.
"""
from fastapi import APIRouter, HTTPException
from typing import Dict, Any, List

router = APIRouter(tags=["Knowledge Base"])

# Lazy singleton — initialized on first request
_skb_service = None


def _get_skb():
    global _skb_service
    if _skb_service is None:
        from dfnetx_core.knowledge.skb_service import SKBService
        _skb_service = SKBService()
    return _skb_service


@router.get(
    "/attacks",
    summary="List all SKB attack entries (summaries)",
    description="Returns lightweight summaries of all attack entries in the DfNetX Knowledge Base.",
)
async def list_attacks():
    skb = _get_skb()
    summaries = skb.list_summaries()
    return {"total": len(summaries), "attacks": summaries}


@router.get(
    "/attacks/{attack_id}",
    summary="Get full SKB attack entry by ID",
    description="Returns the complete knowledge base entry for the specified attack ID.",
)
async def get_attack(attack_id: str):
    skb = _get_skb()
    entry = skb.get_attack(attack_id)
    if not entry:
        raise HTTPException(status_code=404, detail=f"Attack ID '{attack_id}' not found in SKB")
    return entry


@router.get(
    "/tactic/{tactic_name}",
    summary="Get attacks by MITRE tactic/stage",
    description="Returns all SKB entries associated with a given MITRE tactic (e.g. Reconnaissance, Execution).",
)
async def get_attacks_by_tactic(tactic_name: str):
    skb = _get_skb()
    entries = skb.find_by_stage(tactic_name)
    return {"tactic": tactic_name, "total": len(entries), "attacks": entries}


@router.get(
    "/technique/{technique_id}",
    summary="Get attack by MITRE technique ID",
    description="Returns the SKB entry matching a specific MITRE ATT&CK technique ID (e.g. T1059).",
)
async def get_attack_by_technique(technique_id: str):
    skb = _get_skb()
    entry = skb.find_by_technique(technique_id)
    if not entry:
        raise HTTPException(
            status_code=404,
            detail=f"No SKB entry found for technique '{technique_id}'"
        )
    return entry


@router.get(
    "/tactics",
    summary="Get all MITRE ATT&CK tactics in kill-chain order",
    description="Returns all 14 MITRE ATT&CK tactics with metadata in kill-chain order.",
)
async def get_all_tactics():
    skb = _get_skb()
    tactics = skb.get_all_tactics()
    return {"total": len(tactics), "tactics": tactics}


@router.get(
    "/enrichment/{technique_id}",
    summary="Get full enrichment bundle for a technique",
    description=(
        "Returns the full enrichment bundle for a technique ID, including "
        "attack metadata, recommendations, playbook, references, severity, and MITRE info."
    ),
)
async def get_enrichment(technique_id: str):
    skb = _get_skb()
    return skb.get_enrichment_for_technique(technique_id)
