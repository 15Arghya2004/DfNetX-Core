# DfNetX V10 — Package & Module Dependency Graph

This document details all package-level, module-level, and class-level dependencies inside the DfNetX platform, backed by codebase evidence and runtime logs.

---

## 1. Subsystem Level Dependencies

```mermaid
graph TD
    %% Base layers
    Config[dfnetx_core/config/settings] -->|Reads environment| Env[.env file]
    Storage[dfnetx_core/storage/event_store] -->|Depends on settings| Config
    EventBus[dfnetx_core/event_bus/bus] -->|Depends on settings| Config
    
    %% Core engines
    Threat[dfnetx_core/threat_engine/engine] -->|Queries| Storage
    Threat -->|Uses| Normalizer[dfnetx_core/normalization/normalizer]
    Threat -->|Uses| ML[dfnetx_core/ml_engine/engine]
    Threat -->|Uses| RuleStudio[dfnetx_core/rule_define_studio/studio]
    
    Prediction[dfnetx_core/prediction_engine/engine] -->|Reads/Writes| PredStore[dfnetx_core/prediction_engine/storage/prediction_store]
    Prediction -->|Updates| ThreatProfiles[dfnetx_core/threat_engine/profiles]
    
    Correlation[dfnetx_core/threat_engine/correlation/correlation_engine] -->|Reads active chains| Storage
    Correlation -->|Publishes incidents| EventBus
    
    %% Downstream engines
    SOAR[dfnetx_core/response_engine/soar_engine] -->|Subscribes to soar.trigger| EventBus
    SOAR -->|Logs audits| SQLiteSoar[(soar_audit.db)]
    
    Investigation[dfnetx_core/investigation_engine/engine] -->|Spawns worker jobs| JobQueue[dfnetx_core/investigation_engine/queue]
    JobQueue -->|Invokes LLM prompts| AI[dfnetx_core/ai_layer/provider]
    JobQueue -->|Writes reports| Storage
```

---

## 2. Dependency Interface Matrix

| Source Component | Destination Component | Dependency Type | Blocker Level | Evidence in Code | Verification Status |
|---|---|---|---|---|---|
| `dfnetx_core.storage.event_store` | `dfnetx_core.config.settings` | Boot Dependency | **BOOT BLOCKER** | `from dfnetx_core.config.settings import get_settings` | **Verified by Code & Runtime** |
| `dfnetx_core.event_bus.bus` | `dfnetx_core.config.settings` | Boot Dependency | **BOOT BLOCKER** | `from dfnetx_core.config.settings import get_settings` | **Verified by Code & Runtime** |
| `dfnetx_core.normalization.normalizer` | `dfnetx_core.normalization.schema` | Boot Dependency | **BOOT BLOCKER** | `from dfnetx_core.normalization.schema import CanonicalEvent` | **Verified by Code & Runtime** |
| `dfnetx_core.threat_engine.engine` | `dfnetx_core.storage.event_store` | Runtime Dependency | **RUNTIME BLOCKER**| `from dfnetx_core.storage.event_store import get_event_store` | **Verified by Code & Runtime** |
| `dfnetx_core.threat_engine.engine` | `dfnetx_core.ml_engine.engine` | Runtime Dependency | **OPTIONAL** | `from dfnetx_core.ml_engine.engine import MLEngine` | **Verified by Code & Runtime** |
| `dfnetx_core.threat_engine.engine` | `dfnetx_core.rule_define_studio.studio`| Runtime Dependency | **RUNTIME BLOCKER**| `from dfnetx_core.rule_define_studio.studio import RuleStudio` | **Verified by Code & Runtime** |
| `dfnetx_core.prediction_engine.engine` | `dfnetx_core.prediction_engine.services.prediction_service` | Boot Dependency | **BOOT BLOCKER** | `from dfnetx_core.prediction_engine.services.prediction_service import PredictionService` | **Verified by Code & Runtime** |
| `dfnetx_core.prediction_engine.services.prediction_service` | `dfnetx_core.prediction_engine.storage.prediction_store` | Boot Dependency | **BOOT BLOCKER** | `from dfnetx_core.prediction_engine.storage.prediction_store import PredictionStore` | **Verified by Code & Runtime** |
| `dfnetx_core.threat_engine.correlation.correlation_engine` | `dfnetx_core.storage.event_store` | Runtime Dependency | **RUNTIME BLOCKER**| `from dfnetx_core.storage.event_store import get_event_store` | **Verified by Code & Runtime** |
| `dfnetx_core.threat_engine.correlation.correlation_engine` | `dfnetx_core.event_bus.bus` | Runtime Dependency | **RUNTIME BLOCKER**| `from dfnetx_core.event_bus.bus import EventPublisher` | **Verified by Code & Runtime** |
| `dfnetx_core.response_engine.soar_engine` | `dfnetx_core.event_bus.bus` | Boot Dependency | **BOOT BLOCKER** | `from dfnetx_core.event_bus.bus import EventSubscriber` in constructor | **Verified by Code & Runtime** |
| `dfnetx_core.investigation_engine.engine` | `dfnetx_core.ai_layer.provider` | Runtime Dependency | **OPTIONAL** | `from dfnetx_core.ai_layer.provider import get_ai_provider` in `tasks.py` | **Verified by Code & Runtime** |
| `dfnetx_core.api.ws_routes` | `dfnetx_core.event_bus.bus` | Runtime Dependency | **RUNTIME BLOCKER**| `from dfnetx_core.event_bus.bus import EventSubscriber` | **Verified by Code & Runtime** |
| `dfnetx_core.collectors.suricata_collector` | FastAPI HTTP Ingest | Runtime Dependency | **RUNTIME BLOCKER**| `requests.post(f"{API_URL}/threat/events/ingest")` | **Verified by Code & Runtime** |
| `dfnetx_core.collectors.wazuh_collector` | FastAPI HTTP Ingest | Runtime Dependency | **RUNTIME BLOCKER**| `requests.post(f"{API_URL}/threat/events/ingest")` | **Verified by Code & Runtime** |

---

## 3. Detailed Interface Relationships & Evidence

### Relationship 1: Storage Config Lookup
* **Source**: `dfnetx_core.storage.event_store.py` (Class `EventStore`, Function `__init__`)
* **Destination**: `dfnetx_core.config.settings.py` (Class `Settings`, Function `get_settings`)
* **Evidence**:
  - File: `dfnetx_core/storage/event_store.py` Line 23: `self.settings = get_settings()`
  - Code Verification: Verified by code analysis.
  - Runtime Verification: Verified by running `python validation/test_dfnetx_v8.py` where `EventStore` parses properties from settings.
  - Verification Status: **VERIFIED**

### Relationship 2: Event Normalization Ingestion
* **Source**: `dfnetx_core.threat_engine.engine.py` (Class `DfNetXThreatEngine`, Function `process_scef_event`)
* **Destination**: `dfnetx_core.normalization.normalizer.py` (Class `EventNormalizer`, Function `normalize`)
* **Evidence**:
  - File: `dfnetx_core/threat_engine/engine.py` Line 81: `self.normalizer = EventNormalizer()`
  - Code Verification: Verified by code analysis.
  - Runtime Verification: Verified by running integration test suites.
  - Verification Status: **VERIFIED**

### Relationship 3: Premature SOAREngine Subscription
* **Source**: `dfnetx_core.response_engine.soar_engine.py` (Class `SOAREngine`, Function `__init__`)
* **Destination**: `dfnetx_core.event_bus.bus.py` (Class `EventSubscriber`, Function `__init__`)
* **Evidence**:
  - File: `dfnetx_core/response_engine/soar_engine.py` Line 56: `self.subscriber = EventSubscriber()` inside `__init__`.
  - Code Verification: Verified by code analysis.
  - Runtime Verification: Confirmed by uvicorn startup logs showing tracebacks and warning loops: `[Subscriber] Poll error: EventBus not initialized. Call init_bus() first.`
  - Verification Status: **VERIFIED**

### Relationship 4: Predictions Router Incorrect Data Store Mapping
* **Source**: `dfnetx_core.api.dashboard_routes.py` (Function `get_predictions`)
* **Destination**: `dfnetx_core.storage.event_store.py` (Class `EventStore`, Function `get_predictions`)
* **Evidence**:
  - File: `dfnetx_core/api/dashboard_routes.py` Line 103-104: `store = _event_store(); predictions = store.get_predictions()`
  - Code Verification: Verified by code analysis.
  - Runtime Verification: Confirmed by hitting the endpoint `/api/v1/dashboard/predictions` and observing it always returns an empty list, even though the database file `predictions.db` has written rows.
  - Verification Status: **VERIFIED**

### Relationship 5: WS Broadcaster alert polling
* **Source**: `dfnetx_core.api.ws_routes.py` (Function `websocket_live_feed`)
* **Destination**: `dfnetx_core.storage.event_store.py` (Class `EventStore`, Function `get_alerts_since`)
* **Evidence**:
  - File: `dfnetx_core/api/ws_routes.py` Line 51: `alerts = store.get_alerts_since(last_alert_id)`
  - Code Verification: Verified by code analysis.
  - Runtime Verification: Verified by live WS feeds.
  - Verification Status: **VERIFIED**
