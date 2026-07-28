from dfnetx_core.threat_engine.engine import DfNetXThreatEngine
import json

e = DfNetXThreatEngine()
event = {
    'timestamp': '2026-07-28T00:00:00Z',
    'event_type': 'auth_failure',
    'severity': 'high',
    'src_ip': '203.0.113.88',
    'dest_ip': '10.0.0.5',
    'source_type': 'suricata',
    'threat': {'signature': 'Failed login'},
    'payload': {'event_type': 'auth_failure'}
}
alerts = e.process_scef_event(event)
print('alerts', len(alerts))
if alerts:
    print(json.dumps(alerts[0], indent=2))
