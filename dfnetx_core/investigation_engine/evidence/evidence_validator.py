"""
dfnetx_core/investigation_engine/evidence/evidence_validator.py

EvidenceValidator — Extends EvidenceScorer with SHA-256 canonical hashing and evidence integrity validation.
"""
import json
import hashlib
import logging
from typing import List, Dict, Tuple
from dfnetx_core.investigation_engine.evidence.evidence_score import EvidenceScorer

logger = logging.getLogger("dfnetx.investigation.evidence_validator")

class EvidenceValidator(EvidenceScorer):
    """
    Extends EvidenceScorer to provide cryptographic hashing and integrity validation.
    """

    def compute_canonical_hash(self, item: dict) -> str:
        """Computes deterministic SHA-256 hash for an alert or evidence payload."""
        sorted_str = json.dumps(item, sort_keys=True, default=str)
        return hashlib.sha256(sorted_str.encode("utf-8")).hexdigest()

    def validate_evidence_chain(self, threat_findings: List[dict]) -> Tuple[bool, List[dict]]:
        """
        Validates the integrity of an alert evidence list.
        Returns (is_valid: bool, validated_findings: List[dict]).
        """
        validated = []
        chain_valid = True

        for alert in threat_findings:
            h = self.compute_canonical_hash(alert)
            item_copy = dict(alert)
            item_copy["_canonical_hash"] = h

            # Check required fields
            has_id = bool(alert.get("alert_id"))
            has_ip = bool(alert.get("source_ip"))
            
            item_copy["_integrity_valid"] = has_id and has_ip
            if not (has_id and has_ip):
                chain_valid = False

            validated.append(item_copy)

        return chain_valid, validated

    def validate_confidence(self, threat_findings: List[dict]) -> dict:
        """
        Calculates scores via superclass EvidenceScorer and attaches validation verification.
        """
        base_scores = self.calculate_scores(threat_findings)
        chain_valid, _ = self.validate_evidence_chain(threat_findings)

        return {
            "strength": base_scores.get("strength", 0),
            "confidence": base_scores.get("confidence", 0),
            "chain_valid": chain_valid,
            "sample_count": len(threat_findings),
            "merkle_root": self._compute_merkle_root(threat_findings)
        }

    def _compute_merkle_root(self, threat_findings: List[dict]) -> str:
        if not threat_findings:
            return hashlib.sha256(b"").hexdigest()
        hashes = [self.compute_canonical_hash(a) for a in threat_findings]
        concat = "".join(hashes)
        return hashlib.sha256(concat.encode("utf-8")).hexdigest()
