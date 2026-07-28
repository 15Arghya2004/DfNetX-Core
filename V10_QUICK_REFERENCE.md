# DfNetX V10 QUICK REFERENCE GUIDE

## API Endpoints Overview

### Dashboard Prediction Widgets
```bash
# Top 3 predicted next attack stages
GET /api/v1/dashboard/prediction-overview

# 14-stage MITRE ATT&CK progression
GET /api/v1/dashboard/attack-progression?source_ip=192.168.1.100

# Attack timeline for specific IP
GET /api/v1/dashboard/prediction-timeline/192.168.1.100

# Decision explanation for prediction
GET /api/v1/dashboard/prediction-reasoning/192.168.1.100

# Recommended response actions
GET /api/v1/dashboard/recommended-response/192.168.1.100

# Attack knowledge base panel
GET /api/v1/dashboard/knowledge-panel/T1078
```

### Explainability Endpoints
```bash
# Decision tree (correlation + prediction reasoning + threat forecast)
GET /api/v1/explainability/incident/{incident_id}/tree

# Evidence lineage graph
GET /api/v1/explainability/incident/{incident_id}/lineage?depth=5

# Evidence graph integrity validation
GET /api/v1/explainability/incident/{incident_id}/lineage/validate?depth=5

# Full prediction intelligence (attack name + KB + recommendations)
GET /api/v1/explainability/prediction/192.168.1.100
```

---

## Investigation Report Structure

### Master Report Fields (33 total)

#### Core Incident Data
```python
report = {
    "incident_id": "INC-192.168.1.100-1785082250",
    "severity": "HIGH",  # LOW, MEDIUM, HIGH, CRITICAL
    "source_ip": "192.168.1.100",
    "destination_host": "internal-server",
    "attacker_origin": "192.168.1.100",
    "first_seen": "2026-07-27T12:00:00Z",
    "last_seen": "2026-07-27T14:30:00Z",
    "created_at": "2026-07-27T14:35:00Z",
    "case_status": "OPEN",
    "assigned_analyst": "unassigned",
    "resolution_notes": ""
}
```

#### Threat Findings & Enrichment
```python
    "threat_findings": [
        {
            "alert_id": "alert-001",
            "source_type": "generic",
            "generic_origin": "generic_connector_v10",  # ← PRESERVED END-TO-END
            "rule_name": "ET MALWARE Suspicious Process",
            "severity": "high",
            "risk_score": 85,
            "mitre_data": [{"technique_id": "T1059", "name": "Command and Scripting Interpreter"}],
            ...
        }
    ],
    "alerts": "[SAME AS threat_findings - backward compatibility alias]",
    
    "prediction_intelligence": {
        "source_ip": "192.168.1.100",
        "attack_name": "T1059: Command and Scripting Interpreter",
        "attack_description": "Adversary uses command line interface...",
        "mitre_technique": "T1059",
        "mitre_tactic": "Execution",
        "recommended_actions": ["Block cmd.exe", "Enable script logging"],
        "response_playbook": {...},
        "explanation": {...},
        "evidence_links": {...}
    }
```

#### Analysis Results
```python
    "timeline": {...},  # Attack progression stages
    "behavior_analysis": {...},  # Observed behavioral patterns
    "mitre_mapping": {...},  # MITRE technique mapping
    "campaign_analysis": {...},  # Identified campaign association
    "prediction_analysis": {...},  # Escalation/progression analysis
    "evidence_analysis": {...},  # Evidence scoring
    "attack_path": {...},  # Source→Target graph
```

#### Decision Tree & Explainability
```python
    "correlation_explanation": {
        "timeline": [...],  # Stages where alerts correlated
        "behavior": [...],  # Behavioral indicators
        "context": ""  # Additional context notes
    },
    "prediction_explanation": {
        "reasoning": "Multiple command execution attempts detected...",
        "confidence": 0.85,
        "probability": 75,
        "supporting_indicators": [...]
    },
    "threat_forecast": {
        "predicted_next_stage": "Persistence",
        "probability": 72,
        "mitre_technique": "T1547",
        "mitre_tactic": "Persistence"
    }
```

#### Evidence & Lineage
```python
    "evidence_graph": {
        "nodes": [
            {"id": "alert-001", "type": "alert", "generic_origin": "generic_connector_v10"},
            {"id": "target-host", "type": "host"},
            {"id": "origin-abc123", "type": "origin"}
        ],
        "edges": [
            {"from": "source-ip", "to": "alert-001", "label": "triggered"},
            {"from": "alert-001", "to": "target-host", "label": "affected"}
        ]
    },
    "sources_map": {
        "sources_list": ["suricata", "wazuh"],
        "generic_origins": ["generic_connector_v10"],  # ← ALL GENERIC ORIGINS
        "sources_count": 2
    }
```

---

## Generic Connector Metadata Preservation

### End-to-End Flow

**Step 1: Alert Collection**
```python
# Alert arrives with generic_origin field
alert = {
    "alert_id": "alert-001",
    "source_type": "generic",  # Important: identifies generic connector
    "generic_origin": "generic_connector_v10",  # Connector identifier
    "rule_name": "...",
    "severity": "high",
    ...
}
store.store_alert(alert, source_type="generic")
```

**Step 2: Threat Finding**
```python
# ReportBuilder.collect_threats() preserves generic_origin
threat_findings = [
    {
        ...alert fields...,
        "generic_origin": "generic_connector_v10"  # ← PRESERVED
    }
]
```

**Step 3: Sources Tracking**
```python
# SourceTracker collects all generic_origins
sources = {
    "sources_list": ["suricata", "wazuh", "generic"],
    "generic_origins": ["generic_connector_v10"],  # ← COLLECTED
    "sources_count": 3
}
```

**Step 4: Evidence Graph**
```python
# EvidenceGraph nodes include generic_origin
nodes = [
    {
        "id": "alert-001",
        "type": "alert",
        "generic_origin": "generic_connector_v10"  # ← IN NODES
    }
]
```

**Step 5: Export & API**
```python
# JSON Export includes sources_map
report_json = {
    "sources_map": {
        "generic_origins": ["generic_connector_v10"]
    }
}

# API endpoints return generic_origins
GET /api/v1/explainability/incident/INC-001/tree
→ {"generic_origins": ["generic_connector_v10"]}
```

---

## Prediction Intelligence Enrichment

### Architecture: Non-Destructive Layer

```python
# Original forecast (unchanged)
forecast = {
    "source_ip": "192.168.1.100",
    "current_stage": "Initial Access",
    "next_attack": "Persistence",
    "probability": 75,
    "confidence": 0.82
}

# PredictionIntelligenceLayer.enrich() adds fields (preserves originals)
intel_layer = PredictionIntelligenceLayer()
enriched = intel_layer.enrich(forecast)

# Result: Original fields + enrichment
enriched = {
    # Original (preserved)
    "source_ip": "192.168.1.100",
    "current_stage": "Initial Access",
    "next_attack": "Persistence",
    "probability": 75,
    "confidence": 0.82,
    
    # Enrichment (added, non-destructive)
    "attack_name": "T1547: Boot or Logon Initialization Scripts",
    "attack_description": "Adversary may...",
    "mitre_technique": "T1547",
    "mitre_tactic": "Persistence",
    "recommended_actions": ["Block script execution", ...],
    "response_playbook": {...},
    ...
}
```

### Using Enrichment in Code

```python
# In Dashboard Widget
from dfnetx_core.prediction_intelligence.intelligence_layer import PredictionIntelligenceLayer

intel = PredictionIntelligenceLayer()
enriched = intel.enrich(forecast)

card = {
    "attack_name": enriched["attack_name"],  # ← From enrichment
    "mitre_technique": enriched["mitre_technique"],  # ← From enrichment
    "probability": enriched["probability"],  # ← From original
    "recommended_actions": enriched["recommended_actions"]  # ← From enrichment
}

# In Explainability Endpoint
explainability = {
    "attack_name": enriched["attack_name"],
    "decision_reasoning": enriched["explanation"]["reasoning"],
    "mitre_mapping": {
        "technique": enriched["mitre_technique"],
        "tactic": enriched["mitre_tactic"]
    },
    "recommended_actions": enriched["recommended_actions"],
    "response_playbook": enriched["response_playbook"]
}
```

---

## Running Validation Tests

### Full Test Suite
```bash
cd /path/to/mini-soc-defense-platform

# Core integration tests (27 checks)
python validation/test_v10_integration.py

# Extended validation (45 checks)
python validation/test_v10_dashboard_explainability.py

# Expected output: ✓ ALL TESTS PASSED (72/72)
```

### Individual Component Testing
```python
# Test ReportBuilder
from dfnetx_core.investigation_engine.reporting.report_builder import ReportBuilder
builder = ReportBuilder()
report = builder.build_report("192.168.1.100", "INC-001")
assert "prediction_intelligence" in report

# Test Intelligence Enrichment
from dfnetx_core.prediction_intelligence.intelligence_layer import PredictionIntelligenceLayer
intel = PredictionIntelligenceLayer()
enriched = intel.enrich(forecast)
assert "attack_name" in enriched

# Test Narrative Generation
from dfnetx_core.investigation_engine.reporting.narrative_generator import NarrativeGenerator
narrative = NarrativeGenerator().generate(report)
assert "prediction_explanation" in narrative
```

---

## Troubleshooting

### Issue: Generic Origin Not Appearing in Report
**Cause**: Alert missing `generic_origin` field
**Solution**: Ensure alert has `"generic_origin": "generic_connector_v10"` field
```python
alert = {
    ...
    "generic_origin": "generic_connector_v10",  # Must be present
    ...
}
```

### Issue: Prediction Intelligence Fields Missing
**Cause**: ReportBuilder not calling PredictionIntelligenceLayer.enrich()
**Solution**: Verify report_builder.py line 102 includes:
```python
enriched = intel_layer.enrich(prediction_findings)
prediction_intelligence = enriched  # Added to report
```

### Issue: Dashboard Widget Showing "Unknown"
**Cause**: PredictionIntelligenceLayer.enrich() not called before widget
**Solution**: Dashboard routes call `_get_intel(request)` which creates fresh layer:
```python
intel = _get_intel(request)  # Creates PredictionIntelligenceLayer()
enriched = intel.enrich(forecast)
```

### Issue: Narrative Generation Failing with AttributeError
**Cause**: campaign_findings is list instead of dict
**Solution**: Already fixed in narrative_generator.py with isinstance() check
```python
if isinstance(campaign_findings, list):
    campaign_findings = campaign_findings[0] if campaign_findings else {}
```

---

## Development Notes

### Adding New Enrichment Fields
1. Add to PredictionIntelligenceLayer.enrich() return dict
2. Update SKBService.get_enrichment_for_attack() if needed
3. Add to explainability endpoint response
4. Test with extended validation suite

### Adding New Dashboard Widget
1. Create endpoint in dashboard_routes.py
2. Use `_get_intel(request)` helper for PredictionIntelligenceLayer access
3. Call appropriate intelligence_layer method (enrich, explain, get_recommendation, etc.)
4. Add validation test to test_v10_dashboard_explainability.py

### Modifying Report Structure
1. Update master_report dict in report_builder.py
2. Ensure explainability fields included for API endpoints
3. Update narrative_generator.py if new fields need narrative sections
4. Add validation checks to test suites

---

## Performance Characteristics

| Component | Latency | Notes |
|-----------|---------|-------|
| ReportBuilder | 50-100ms | Collects from 5 collectors, runs 8 analyzers |
| PredictionIntelligenceLayer.enrich() | 10-20ms | SKB lookup + reasoning |
| Dashboard widget (prediction-overview) | 30-50ms | Enriches top 3 forecasts |
| Explainability tree endpoint | 40-80ms | Builds decision tree + lineage |
| PDF export | 200-500ms | Calls NarrativeGenerator + PDF assembly |
| JSON export | 20-40ms | Direct serialization |

---

**Last Updated**: 2026-07-27  
**V10 Status**: Production Ready ✅  
**All Tests**: Passing (72/72) ✅
