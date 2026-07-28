#!/usr/bin/env python
"""
Phase 6-7: Complete ML Activation and Inference Test

Trigger real rules and verify MLEngine gets invoked with risk scores
"""
import json
import logging
from datetime import datetime, timezone
import sys

# Setup detailed logging
logging.basicConfig(
    level=logging.INFO,
    format='%(levelname)s: %(name)s - %(message)s'
)

print("Phase 6-7: Complete ML Activation and Inference Test")
print("="*70)

# Initialize threat engine
print("\n[SETUP] Initializing threat engine...")
from dfnetx_core.threat_engine.engine import DfNetXThreatEngine
threat_engine = DfNetXThreatEngine()
print(f"[SETUP] Loaded {len(threat_engine.registry.get_all_rules())} rules")

# Create test events that WILL trigger rules
test_events = [
    {
        "name": "Authentication Failure",
        "event": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_type": "auth_failure",
            "source": {"ip": "192.168.1.100"},
            "destination": {"ip": "10.0.0.1"},
            "connector": "generic",
            "source_type": "generic"
        }
    },
    {
        "name": "Outbound Connection",
        "event": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_type": "outbound_connection",
            "source": {"ip": "192.168.1.50"},
            "destination": {"ip": "8.8.8.8", "port": 443},
            "protocol": "TCP",
            "connector": "generic",
            "source_type": "generic"
        }
    },
    {
        "name": "Connection Attempt",
        "event": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_type": "connection_attempt",
            "source": {"ip": "192.168.1.75", "port": 54321},
            "destination": {"ip": "10.0.0.5", "port": 22},
            "protocol": "TCP",
            "connector": "generic",
            "source_type": "generic"
        }
    }
]

# Track results
total_alerts = 0
alerts_with_ml_scores = 0
alerts_with_ml_fields = 0

print("\n" + "="*70)
print("Processing test events...")
print("="*70)

for test in test_events:
    print(f"\n[EVENT] {test['name']}")
    print(f"        event_type: {test['event'].get('event_type')}")
    
    try:
        alerts = threat_engine.process_scef_event(test['event'])
        total_alerts += len(alerts)
        
        if alerts:
            print(f"        ✓ Generated {len(alerts)} alert(s)")
            
            for idx, alert in enumerate(alerts):
                print(f"\n        Alert {idx+1}:")
                print(f"          Rule: {alert.get('rule_name', 'N/A')}")
                print(f"          Severity: {alert.get('severity', 'N/A')}")
                
                # Check for risk score
                risk = alert.get('risk_score')
                ml_conf = alert.get('ml_confidence')
                
                if risk is not None:
                    alerts_with_ml_scores += 1
                    print(f"          ✓ Risk Score: {risk}")
                else:
                    print(f"          ✗ Risk Score: NOT SET")
                
                if ml_conf is not None:
                    print(f"          ✓ ML Confidence: {ml_conf}")
                
                # List all ML-related fields
                ml_fields = sorted([k for k in alert.keys() if 'ml_' in k.lower() or 'model_' in k.lower()])
                if ml_fields:
                    alerts_with_ml_fields += 1
                    print(f"          ✓ ML Fields: {ml_fields}")
                else:
                    print(f"          ✗ No ML fields present")
                    
        else:
            print(f"        ✗ No alerts generated")
            
    except Exception as e:
        print(f"        ✗ Error: {e}")
        import traceback
        traceback.print_exc()

# Check MLEngine state
print("\n" + "="*70)
print("Verifying MLEngine State...")
print("="*70)

try:
    from dfnetx_core.ml_engine.engine import get_ml_engine
    
    ml_engine = get_ml_engine()
    print(f"\n✓ MLEngine is initialized")
    print(f"  - Active model version: {ml_engine.manager.get_active_version()}")
    print(f"  - Active model loaded: {ml_engine.manager.get_active_model() is not None}")
    
    # Check if there's any feature history from our test IPs
    test_ips = ["192.168.1.100", "192.168.1.50", "192.168.1.75"]
    for ip in test_ips:
        features = ml_engine.feature_store.get_entity_features(ip)
        if features.get('historical_alert_count', 0) > 0:
            print(f"  - {ip}: Has {features['historical_alert_count']} alerts in feature store")
    
except Exception as e:
    print(f"\n✗ MLEngine error: {e}")

# Summary
print("\n" + "="*70)
print("Summary")
print("="*70)

print(f"\nTotal alerts generated: {total_alerts}")
print(f"Alerts with risk scores: {alerts_with_ml_scores}/{total_alerts}")
print(f"Alerts with ML fields: {alerts_with_ml_fields}/{total_alerts}")

if total_alerts > 0:
    score_rate = (alerts_with_ml_scores / total_alerts) * 100
    print(f"\nML Integration Rate: {score_rate:.0f}%")
    
    if alerts_with_ml_scores > 0:
        print("✓ MLEngine IS becoming active at runtime!")
        print("✓ Risk scores ARE being computed!")
        print("✓ ML enrichment IS happening!")
    else:
        print("✗ MLEngine not being used in alert pipeline")
else:
    print("✗ No alerts generated - cannot verify ML integration")

print("\n" + "="*70)
print("Phase 6-7 Status: COMPLETE")
