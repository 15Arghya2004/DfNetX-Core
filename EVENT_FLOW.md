# DfNetX V10 — Event Bus Topics & Handler Wires

This document registers all topics, JSON payloads, callbacks, and handler linkages managed by the SQLite event bus.

---

## 1. Event Bus Routing Graph

```
 [Log Normalized]
        │
        ▼ (Topic: "events.raw")
  [sub_raw Poller Thread] ---> Callback: handle_raw()
                                    │
                                    ▼ (invokes DfNetXThreatEngine.process_scef_event)
                             [Alert Fired]
                                    │
                                    ▼ (Topic: "alerts.generated")
                             [sub_alerts Poller Thread] ---> Callback: handle_alert()
                                                                   │
                                                                   ├──► CorrelationEngine.ingest_alert
                                                                   │       │
                                                                   │       └──► Promote Incident
                                                                   │               │
                                                                   │               ▼ (Topic: "incidents.correlated")
                                                                   │         [sub_incidents Poller Thread]
                                                                   │               │
                                                                   │               ├──► Callback: handle_incident()
                                                                   │               │        └─► InvestigationStudioEngine
                                                                   │               │
                                                                   │               └──► Callback: _handle_soar_trigger()
                                                                   │                        └─► SOAREngine Playbooks
                                                                   │
                                                                   └──► PredictionEngine.analyze_alert
```

---

## 2. Topic & Schema Directory

### Topic A: `"events.raw"`
* **Publisher**: `dfnetx_core/api/threat_routes.py`
* **Subscriber**: `dfnetx_core/event_bus/subscribers.py` (Subscriber `sub_raw`, Callback `handle_raw`)
* **Message Schema**: Canonical Event JSON.
* **Payload Shape**:
```json
{
  "event_id": "EVT-83D04F8A",
  "timestamp": "2026-07-27T08:00:00.000Z",
  "event_type": "suricata_alert",
  "severity": "3",
  "source": { "ip": "10.0.0.100", "port": 49832 },
  "destination": { "ip": "192.168.1.15", "port": 80 },
  "threat": { "signature": "ET WEB_SPECIFIC_APPS Drupal SQL Injection", "category": "Web Application Attack" },
  "raw_event": { ... }
}
```

### Topic B: `"alerts.generated"`
* **Publisher**: `dfnetx_core/threat_engine/engine.py` (when a signature or ML anomaly matches)
* **Subscriber**: `dfnetx_core/event_bus/subscribers.py` (Subscriber `sub_alerts`, Callback `handle_alert`)
* **Message Schema**: Threat Alert JSON.
* **Payload Shape**:
```json
{
  "alert_id": "ALT-C837D912",
  "timestamp": "2026-07-27T08:00:01.000Z",
  "rule_id": "8a011234-921a-4c22-b12e-839218d84fcf",
  "rule_name": "Drupal Drupalgeddon SQL Injection",
  "source_ip": "10.0.0.100",
  "severity": "high",
  "risk_score": 85.0,
  "payload": { ... }
}
```

### Topic C: `"incidents.correlated"`
* **Publisher**: `dfnetx_core/threat_engine/correlation/correlation_engine.py`
* **Subscriber**:
  - `dfnetx_core/event_bus/subscribers.py` (Subscriber `sub_incidents`, Callback `handle_incident`)
  - `dfnetx_core/response_engine/soar_engine.py` (Subscriber `self.subscriber`, Callback `_handle_soar_trigger`)
* **Message Schema**: Correlated Incident JSON.
* **Payload Shape**:
```json
{
  "incident": {
    "incident_type": "correlated",
    "chain_id": "CHN-E8D918CF",
    "correlation_key": "ip:10.0.0.100",
    "source_ip": "10.0.0.100",
    "severity": "high",
    "risk_score": 85.0,
    "sources": ["suricata", "wazuh"],
    "alert_count": 3,
    "rule_names": ["Drupal Drupalgeddon SQL Injection", "Suspicious Web Requests", "Privilege Escalation Attempt"],
    "first_seen": "2026-07-27T07:58:00Z",
    "last_seen": "2026-07-27T08:00:01Z",
    "stage": "Execution",
    "alerts": [ ... ]
  }
}
```

### Topic D: `"soar.trigger"`
* **Publisher**: `dfnetx_core/threat_engine/correlation/correlation_engine.py` (published when an incident matches critical thresholds).
* **Subscriber**: `dfnetx_core/response_engine/soar_engine.py` (Callback `_handle_soar_trigger`).
* **Message Schema**: Identical to incident payload.
