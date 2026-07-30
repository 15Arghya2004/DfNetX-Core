import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def test_mitre_hits_are_normalized_for_dashboard():
    from dfnetx_core.storage.event_store import get_event_store

    store = get_event_store()
    alert = {
        "alert_id": "regression-mitre-alert",
        "rule_id": "rule-mitre-regression",
        "rule_name": "Regression MITRE Alert",
        "severity": "high",
        "risk_score": 80,
        "source_ip": "203.0.113.10",
        "affected_host": "regression-host",
        "source_type": "suricata",
        "timestamp": "2026-07-28T00:00:00Z",
        "mitre_enrichment": [
            {"id": "T1078", "name": "Valid Accounts", "tactic": "Initial Access"}
        ],
    }
    assert store.store_alert(alert, source_type="suricata") is True

    hits = store.get_mitre_hits()
    assert any(hit.get("technique_id") == "T1078" and hit.get("count", 0) >= 1 for hit in hits)
