"""
dfnetx_core/ml_engine/feature_pipeline.py
Feature Engineering Pipeline mapping CanonicalEvent models and historical context to feature vectors.
"""
import numpy as np
from dfnetx_core.normalization.schema import CanonicalEvent
from dfnetx_core.ml_engine.config import MITRE_TACTICS

class FeaturePipeline:
    def __init__(self):
        # Feature names definition for consistency and schema hashing
        self.feature_names = [
            "severity_score",
            "is_tcp",
            "is_udp",
            "is_icmp",
            "is_http",
            "src_port_normalized",
            "dst_port_normalized",
            "asset_criticality",
            "historical_alerts",
            "average_historical_risk",
            "reputation_score"
        ] + [f"tactic_{t}" for t in MITRE_TACTICS]

    def extract_features(self, event: CanonicalEvent, history: dict) -> dict:
        """
        Extract numerical features from CanonicalEvent and historical store.
        Returns a dictionary of feature name -> float.
        """
        # 1. Severity Score mapping
        sev_map = {"critical": 1.0, "high": 0.8, "medium": 0.5, "low": 0.2, "info": 0.0, "informational": 0.0}
        sev = str(event.severity).lower()
        severity_score = sev_map.get(sev, 0.3)

        # 2. Protocol parsing
        proto = str(event.network.get("protocol", "unknown")).lower()
        is_tcp = 1.0 if proto == "tcp" else 0.0
        is_udp = 1.0 if proto == "udp" else 0.0
        is_icmp = 1.0 if proto == "icmp" else 0.0
        is_http = 1.0 if proto == "http" else 0.0

        # 3. Ports normalization
        src_port = float(event.source.port or 0)
        dst_port = float(event.destination.port or 0)
        src_port_normalized = src_port / 65535.0
        dst_port_normalized = dst_port / 65535.0

        # 4. Asset Criticality (enriched metadata or fallback)
        asset_criticality = 0.3
        raw = event.raw_event
        if isinstance(raw, dict):
            asset_criticality = float(raw.get("destination_criticality", 0.3))

        # 5. Historical records
        historical_alerts = float(history.get("historical_alert_count", 0)) / 100.0
        average_historical_risk = float(history.get("average_risk_score", 0.0)) / 100.0

        # 6. Reputation score (reputation query payload)
        reputation_score = 0.0
        ti = raw.get("ti_enrichment", {}) if isinstance(raw, dict) else {}
        if ti:
            vt = ti.get("virustotal", {})
            abuse = ti.get("abuseipdb", {})
            positives = int(vt.get("positives", 0))
            abuse_score = int(abuse.get("abuseConfidenceScore", 0))
            if positives > 0 or abuse_score > 0:
                reputation_score = max(positives / 10.0, abuse_score / 100.0)

        # 7. MITRE stage hot encoding
        tactic = "Unknown"
        threat_mapping = event.threat.mitre_tactics
        if threat_mapping and isinstance(threat_mapping, list) and len(threat_mapping) > 0:
            tactic = str(threat_mapping[0])
        elif event.threat.category:
            tactic = str(event.threat.category)

        tactics_features = {}
        for t in MITRE_TACTICS:
            tactics_features[f"tactic_{t}"] = 1.0 if t.lower() == tactic.lower() else 0.0

        features = {
            "severity_score": severity_score,
            "is_tcp": is_tcp,
            "is_udp": is_udp,
            "is_icmp": is_icmp,
            "is_http": is_http,
            "src_port_normalized": src_port_normalized,
            "dst_port_normalized": dst_port_normalized,
            "asset_criticality": asset_criticality,
            "historical_alerts": historical_alerts,
            "average_historical_risk": average_historical_risk,
            "reputation_score": reputation_score,
        }
        features.update(tactics_features)
        return features

    def to_vector(self, features_dict: dict) -> np.ndarray:
        """Converts feature dictionary to a consistent numpy vector."""
        vec = []
        for name in self.feature_names:
            vec.append(features_dict.get(name, 0.0))
        return np.array(vec, dtype=np.float32)
