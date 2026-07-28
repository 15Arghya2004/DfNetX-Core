# DfNetX V10 — Component Map

This document maps all physical repository directories, packages, modules, classes, and functions back to verified code patterns.

---

## 1. Physical Repository Directories & Packages

| Folder/Package Path | System Domain | Core Purpose | Verification Evidence |
|---|---|---|---|
| `dfnetx_core/ai_layer` | AI / Reports Generation | Houses LLM wrappers (GPT-4o, Gemini, Dummy) | `import openai`, `import google.generativeai` in `provider.py` |
| `dfnetx_core/api` | REST APIs & Websockets | Exposes FastAPI controllers for ingestion, dashboard, etc. | `@router.get`, `@router.post` decorators in routes |
| `dfnetx_core/case_management` | Ticketing / Incident Workflow | Manages analyst casework ticket lifecycles | Class `CaseManager` in `case_manager.py` |
| `dfnetx_core/collectors` | Input Agents / Log Tails | Tails logs (`eve.json`, `alerts.json`) and forwards to API | Infinite polling loop in `suricata_collector.py` / `wazuh_collector.py` |
| `dfnetx_core/config` | Environmental Config | Config settings and secrets loader | Class `Settings` subclass of `BaseSettings` in `settings.py` |
| `dfnetx_core/connector_framework`| Threat Intelligence Feeds | Enriches IP addresses dynamically | Class `ConnectorRegistry` in `registry.py` |
| `dfnetx_core/enrichment` | Metadata Enrichment | Maps MITRE vectors and enriches indicators | Classes `MitreMapper` and `ThreatIntelEnricher` |
| `dfnetx_core/event_bus` | In-process Queue & Bus | SQLite pub/sub message broker | Classes `EventPublisher`, `EventSubscriber`, and `Queue` |
| `dfnetx_core/investigation_engine`| Incident Report Studio | Background worker generating incident summaries | Class `InvestigationStudioEngine` in `engine.py` |
| `dfnetx_core/metrics` | System Metrics | Live latency and counter trackers | Class `MetricsCollector` in `metrics_collector.py` |
| `dfnetx_core/ml_engine` | Machine Learning Scorer | Risk scoring and anomaly classifiers | Class `ModelRegistry` and `MLEngine` orchestrator |
| `dfnetx_core/normalization` | Telemetry Normalization | Maps incoming logs to canonical JSON schemas | Class `EventNormalizer` and `CanonicalEvent` pydantic models |
| `dfnetx_core/prediction_engine` | Attack Forecasting | Groups alerts by IP and forecasts next step | Class `PredictionEngine` and service `PredictionService` |
| `dfnetx_core/response_engine` | Remediation / Playbooks | Orchestrates active response actions (block IP, etc.) | Class `SOAREngine` in `soar_engine.py` |
| `dfnetx_core/rule_define_studio` | Threat Detection Rules | Rules Pack CRUD, test endpoints, and hot reloading | Classes `RuleStudio` and `RDFHotReloader` |
| `dfnetx_core/storage` | Database Operations | Master database wrapper for SQLite events | Class `EventStore` in `event_store.py` |
| `dfnetx_core/suppression` | Alert Whitelisting | Evaluates whitelisting, rule, and window suppressions| Class `SuppressionEngine` in `suppression_engine.py` |
| `dfnetx_core/threat_engine` | Central Detection Engine | Normalizes events, scores risk, runs rule engine | Class `DfNetXThreatEngine` in `engine.py` |

---

## 2. Core Modules & Exports

### Config Subsystem
* **File**: `dfnetx_core/config/settings.py`
* **Classes**: `Settings` (inherits from `pydantic_settings.BaseSettings`)
* **Functions**: `get_settings()`
* **Global Variables**: None
* **Singletons**: Cached `get_settings` output
* **Dependencies**: `pydantic_settings`
* **Used By**: Almost all backend modules

### Storage Subsystem
* **File**: `dfnetx_core/storage/event_store.py`
* **Classes**: `EventStore`
* **Functions**: `get_event_store()`, `_connect()`
* **Global Variables**: `_event_store_instance` (singleton pointer)
* **Singletons**: `EventStore`
* **Dependencies**: `sqlite3`
* **Used By**: API routers, Collectors, Engine subscribers

### EventBus Subsystem
* **File**: `dfnetx_core/event_bus/bus.py`
* **Classes**: `EventPublisher`, `EventSubscriber`
* **Functions**: `init_bus(db_path)`, `_get_db()`, `read_topic_events(topic, limit)`
* **Global Variables**: `_db_path`, `_initialized`, `_bus_lock`
* **Singletons**: Database state context (`_db_path` / `_initialized`)
* **Dependencies**: `sqlite3`, `threading`
* **Used By**: Engine subscribers, API routers, SOAR

### Normalization Subsystem
* **File**: `dfnetx_core/normalization/normalizer.py`
* **Classes**: `EventNormalizer`, `NormalizerRegistry`
* **Functions**: `get_registry()`, `detect_source(raw)`, `normalize(raw, source)`
* **Global Variables**: `_registry`
* **Singletons**: `NormalizerRegistry`
* **Dependencies**: Pydantic models from `schema.py`
* **Used By**: `DfNetXThreatEngine`, Ingestion routers

### Threat Engine Subsystem
* **File**: `dfnetx_core/threat_engine/engine.py`
* **Classes**: `DfNetXThreatEngine`
* **Functions**: `process_scef_event(raw)`, `reload_rules()`
* **Global Variables**: None
* **Singletons**: None (instantiated inside `EnginesState` in `main.py`)
* **Dependencies**: `EventNormalizer`, `MLEngine`, `RuleStudio`, `MitreMapper`
* **Used By**: FastAPI lifespan configuration

### Prediction Engine Subsystem
* **File**: `dfnetx_core/prediction_engine/engine.py`
* **Classes**: `PredictionEngine`
* **Functions**: `analyze_alert(alert)`, `get_forecast(source_ip)`
* **Global Variables**: None
* **Singletons**: None (instantiated inside `EnginesState` in `main.py`)
* **Dependencies**: `PredictionService`
* **Used By**: FastAPI lifespan configurations

### Correlation Engine Subsystem
* **File**: `dfnetx_core/threat_engine/correlation/correlation_engine.py`
* **Classes**: `CorrelationEngine`, `CorrelationBucket`
* **Functions**: `get_correlation_engine()`, `ingest_alert(alert)`, `get_active_buckets()`
* **Global Variables**: `_correlation_instance` (singleton pointer)
* **Singletons**: `CorrelationEngine`
* **Dependencies**: `EventStore`, `EventPublisher`
* **Used By**: `subscribers.py`

### SOAR Engine Subsystem
* **File**: `dfnetx_core/response_engine/soar_engine.py`
* **Classes**: `SOAREngine`
* **Functions**: `get_soar_engine()`, `trigger_playbook()`, `execute_action()`
* **Global Variables**: `_soar_instance` (singleton pointer)
* **Singletons**: `SOAREngine` (intended singleton)
* **Dependencies**: `EventSubscriber`, `sqlite3`, `queue`
* **Used By**: `soar_routes.py`

### Investigation Engine Subsystem
* **File**: `dfnetx_core/investigation_engine/engine.py`
* **Classes**: `InvestigationStudioEngine`
* **Functions**: `trigger_investigation()`, `execute_policy_generation()`
* **Global Variables**: None
* **Singletons**: None
* **Dependencies**: `ReportScheduler`, `ReportStore`, `CaseManager`, `AI Layer`
* **Used By**: `main.py` EnginesState

---

## 3. Physical Layout Verification (Evidence Indicators)
* **Code verification**: File paths mapped explicitly from codebase imports (e.g. `from dfnetx_core.event_bus.bus import init_bus`).
* **Runtime verification**: Confirmed via the successful execution of `validation/test_dfnetx_v8.py` which instantiates classes directly from the listed paths and runs logic.
