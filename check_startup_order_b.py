#!/usr/bin/env python
"""
Phase 5B: Test with Real Rule Matching

Create a test event that will actually match one of the loaded rules
"""
import json
import logging
from datetime import datetime, timezone

# Enable debug logging to see all ML activity
logging.basicConfig(
    level=logging.DEBUG,
    format='%(name)s - %(levelname)s - %(message)s'
)

print("Phase 5B: Testing with Real Rule Matching")
print("="*60)

# Step 1: Initialize threat engine
print("\n1. Initializing threat engine...")
from dfnetx_core.threat_engine.engine import DfNetXThreatEngine

threat_engine = DfNetXThreatEngine()
print(f"   ✓ Loaded {len(threat_engine.registry.get_all_rules())} rules")

# List the available rules
print("\n   Available rules:")
for idx, rule in enumerate(threat_engine.registry.get_all_rules()[:5]):
    print(f"     {idx+1}. {rule.get('rule_name', 'Unknown')} (ID: {rule.get('rule_id', 'Unknown')})")

# Step 2: Create a test event that matches a known rule
# Most SIEM rules look for specific conditions. Let's trigger a simple one.
print("\n2. Creating test event...")

test_events = [
    # Event 1: Port scan-like event
    {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event_type": "network_connection",
        "source": {"ip": "192.168.1.100", "port": 54321},
        "destination": {"ip": "10.0.0.1", "port": 22},
        "protocol": "TCP",
        "connector": "generic",
        "source_type": "generic",
        "action": "connect_attempt"
    },
    # Event 2: Multiple failed login attempts
    {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event_type": "authentication_failure",
        "source": {"ip": "192.168.1.50"},
        "destination": {"ip": "10.0.0.5"},
        "connector": "generic",
        "source_type": "generic",
        "failure_count": 5,
        "failure_reason": "Invalid credentials"
    },
    # Event 3: Data exfiltration-like event
    {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event_type": "file_transfer",
        "source": {"ip": "192.168.1.75"},
        "destination": {"ip": "8.8.8.8"},
        "protocol": "HTTPS",
        "bytes_transferred": 1000000,
        "connector": "generic",
        "source_type": "generic"
    }
]

# Process each test event
for test_idx, test_event in enumerate(test_events):
    print(f"\n3.{test_idx+1}. Processing event: {test_event.get('event_type')}")
    
    try:
        alerts = threat_engine.process_scef_event(test_event)
        
        if alerts:
            print(f"      ✓ Generated {len(alerts)} alert(s)")
            
            for alert_idx, alert in enumerate(alerts):
                print(f"\n      Alert {alert_idx+1}:")
                print(f"        Rule: {alert.get('rule_name', 'Unknown')}")
                print(f"        Severity: {alert.get('severity', 'Unknown')}")
                print(f"        Risk Score: {alert.get('risk_score', 'NOT SET')}")
                print(f"        ML Confidence: {alert.get('ml_confidence', 'NOT SET')}")
                
                # Check for ML enrichment fields
                ml_fields = [k for k in alert.keys() if k.startswith('ml_') or k.startswith('model_')]
                if ml_fields:
                    print(f"        ML Fields Present: {ml_fields}")
                    for field in ml_fields:
                        val = alert[field]
                        if isinstance(val, dict):
                            print(f"          - {field}: {list(val.keys())} (dict)")
                        elif isinstance(val, (int, float, str)):
                            print(f"          - {field}: {val}")
                        else:
                            print(f"          - {field}: {type(val).__name__}")
                else:
                    print(f"        NO ML fields in alert")
                    print(f"        Alert keys: {list(alert.keys())}")
        else:
            print(f"      No alerts generated")
            
    except Exception as e:
        print(f"      ✗ Error processing event: {e}")
        import traceback
        traceback.print_exc()

# Step 4: Check if MLEngine was accessed
print("\n\n4. Checking MLEngine state after processing...")
try:
    from dfnetx_core.ml_engine.engine import get_ml_engine
    
    ml_engine = get_ml_engine()
    print(f"   ✓ MLEngine is active")
    print(f"   - Active model version: {ml_engine.manager.get_active_version()}")
    print(f"   - Active model loaded: {ml_engine.manager.get_active_model() is not None}")
    
    # Check feature store statistics
    features_stats = ml_engine.feature_store.get_entity_features("192.168.1.100")
    print(f"   - Feature store has history for test IPs: {bool(features_stats)}")
    
except Exception as e:
    print(f"   ✗ Error checking MLEngine: {e}")

print("\n" + "="*60)
print("Phase 5B Status: COMPLETE")
