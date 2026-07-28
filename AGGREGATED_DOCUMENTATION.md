# Aggregated Documentation for mini-soc-defense-platform

This file aggregates the repository's non-secret `.md` and `.txt` documentation files.

---

## Table of Contents
- ARCHITECTURE.md
- DATA_FLOW.md
- RUNTIME_FLOW.md
- QUEUE_FLOW.md
- SYSTEM_MAP.md
- OBJECT_GRAPH.md
- BOOT_GRAPH.md
- BOOT_BLOCKERS.md
- ISSUES.md
- FIX_PLAN.md
- FINAL_ARCHITECTURE_BIBLE.md
- REMEDIATION_SEQUENCE.md
- EXECUTION_TIMELINE.md
- DEPLOYMENT.md
- PRODUCTION_READINESS_REPORT.md
- README.md

---

## From: ARCHITECTURE.md

```
# DfNetX V10 — Architecture and Data Flow

This document details the software architecture, runtime dependencies, and end-to-end data pipeline flow of the DfNetX platform.

---

## 1. High-Level Architecture Diagram

```mermaid
graph TD
	 %% External Interfaces & User
	 User([Security Analyst / User]) <-->|HTTPS / WSS| Nginx[Nginx Dashboard Proxy]
	 Nginx <-->|Proxy Events / WS| Backend[FastAPI dfnetx-core]
    
	 %% Collectors
	 Suricata[Suricata IDS] -->|eve.json| S_Col[suricata-collector]
	 WazuhAgent[Wazuh Agent] -->|logs| WazuhMgr[Wazuh Manager]
	 WazuhMgr -->|alerts.json| W_Col[wazuh-collector]
    
	 %% Data Ingestion
	 S_Col -->|HTTP POST /threat/events/ingest| Backend
	 W_Col -->|HTTP POST /threat/events/ingest| Backend
    
	 %% Internal Event Queue / Core Engines
	 Backend -->|Publish Raw Event| Bus[(SQLite Event Bus)]
	 Bus -->|Subscriber: Raw Event| Threat[DfNetX Threat Engine]
    
	 Threat -->|Process / Apply Rules| Rules[(Rules Pack JSON)]
	 Threat -->|Generate Alert| Bus
    
	 Bus -->|Subscriber: Alert| Predict[Prediction Engine]
	 Bus -->|Subscriber: Alert| Correlate[Correlation Engine]
    
	 %% Machine Learning Scorer & Context
	 Threat -->|Extract Features| ML[ML Engine Scorer]
	 ML -->|Risk Score / Classify| Threat
    
	 %% Persistence
	 Threat -->|Write Raw & Alerts| EventStore[(SQLite events.db)]
	 Predict -->|Write Forecast| PredStore[(SQLite predictions.db)]
	 Correlate -->|Write Chains & Incidents| EventStore
    
	 %% Automated Response & Investigation
	 Correlate -->|Publish Correlated Incident| Bus
	 Bus -->|Subscriber: Incident| Investigation[Investigation Studio]
	 Bus -->|Subscriber: Incident| SOAR[SOAR Response Engine]
    
	 Investigation -->|Trigger Async Job| JobQueue[(SQLite investigations.db)]
	 JobQueue -->|Worker Thread| AI[AI Layer: GPT-4o / Gemini]
	 AI -->|Generate Report PDF/JSON| EventStore
    
	 SOAR -->|Async Worker Queue| Remediation[Simulated Active Response / logs]
	 Remediation -->|Write Audit Trails| SoarStore[(SQLite soar_audit.db)]
```

---

## From: DATA_FLOW.md

```
# DfNetX V10 — End-to-End Log Pipeline & Data Flow

This document details every transition point, schema payload, and runtime thread involved in processing security alerts from Suricata to the analyst's browser.

---

## 1. Complete Log Data Pipeline Flow

```
[Suricata IDS]
	│ (eve.json file write)
	▼
[suricata_collector.py]
	│ (HTTP POST /threat/events/ingest)
	▼
[threat_routes.py]
	│ (EventNormalizer.normalize)
	▼
[normalizer.py] ---> [CanonicalEvent Schema]
	│ (EventPublisher.publish)
	▼
[SQLite EventBus Queue] (events table)
	│ (EventSubscriber poll loop)
	▼
[DfNetXThreatEngine] (engine.py) <---> [MLEngine (Risk inference)]
	│ (EventPublisher.publish alert)
	▼
[SQLite EventBus Queue] (events table)
	│
	├───► [CorrelationEngine] (correlation_engine.py)
	│         │ (Promote Incident)
	│         ▼
	│     [EventPublisher.publish incident] ---> [SQLite events.db] (incidents table)
	│                                                 │ (WS Broadcaster thread)
	│                                                 ▼
	│                                             [WebSocket /ws/live] ---> [Analyst Browser]
	│
	├───► [PredictionEngine] (engine.py) ---> [SQLite predictions.db]
	│
	└───► [SOAREngine] (soar_engine.py) ---> [SQLite soar_audit.db]
```

---

## From: RUNTIME_FLOW.md

```
# DfNetX V10 — Subsystem Runtime Boot Flow

This document details the exact execution steps of every subsystem during the platform boot phase.

---

## 1. Step-by-Step Subsystem Boot Sequence

### Step 1: Settings Config Initialization
* **File**: `dfnetx_core/config/settings.py`
* **Class**: `Settings`
* **Function**: `get_settings()`
* **Input**: Environment variables, `.env` file values, and `/run/secrets/` files.
* **Output**: Cached `Settings` object instance containing path references and security keys.
* **Thread**: Uvicorn Main Thread (ID: Main)
* **Database**: None
* **Queue**: None
* **Dependencies**: `pydantic_settings`
* **Exceptions**: `ValidationError` (if environment values violate schemas).

### Step 2: Logging Setup
* **File**: `main.py`
* **Class**: None
* **Function**: `setup_logging` (inferred or standard logging config)
* **Input**: Log levels (e.g. `LOG_LEVEL` env variable).
* **Output**: Configured Python logger handlers.
* **Thread**: Uvicorn Main Thread
* **Database**: None
* **Queue**: None
* **Dependencies**: Python standard library `logging`
* **Exceptions**: None

### Step 3: SQLite EventStore Initialization
* **File**: `dfnetx_core/storage/event_store.py`
* **Class**: `EventStore`
* **Function**: `get_event_store()` / `_connect()`
* **Input**: `settings.events_db` path string.
* **Output**: Writable SQLite database file connection.
* **Thread**: Uvicorn Main Thread
* **Database**: `events.db`
* **Queue**: None
* **Dependencies**: `sqlite3`
* **Exceptions**: `sqlite3.OperationalError` (if directory path `/data/` is unwritable).

---

## From: QUEUE_FLOW.md

```
# DfNetX V10 — Queue & Buffer Architecture

This document describes all queue types, data boundaries, broker patterns, and serialization methods utilized across the DfNetX platform.

---

## 1. Queue Configuration & Mapping Matrix

| Queue Instance Name | Subsystem / Class | Queue Type | Backing Storage | Maximum Bound | Data Serialization |
|---|---|---|---|---|---|
| **EventBus Queue** | `EventPublisher` / `Subscriber` | Broker Queue | SQLite database file (`events` table) | Unlimited (Disk capacity) | JSON string (`json.dumps` payload) |
| **`self.playbook_queue`** | `SOAREngine` | Worker Queue | Python In-memory `queue.Queue` | Unbounded | In-memory python dictionary |
| **`self.job_queue`** | `InvestigationStudioEngine` | Worker Queue | Python In-memory `queue.Queue` | Unbounded | In-memory python dictionary |
| **`_learning_queue`** | `OnlineLearningWorker` | Worker Queue | Python In-memory `queue.Queue` | 5,000 items | In-memory python dictionary |

---

## From: SYSTEM_MAP.md

```
# DfNetX V10 — System Map

This document provides a comprehensive mapping of the directory structure, packages, services, containers, APIs, WebSockets, schedulers, collectors, databases, and configuration assets within the DfNetX platform.

---

## 1. Directory Structure Mapping

```
mini-soc-defense-platform/
│
├── main.py                            ← FastAPI application entry point
├── requirements.txt                   ← Python dependencies
├── docker-compose.yml                 ← Multi-container orchestration
├── Dockerfile                         ← Container build definition
├── .env / .env.example                ← Environment variable configuration
├── API_REFERENCE.md                   ← REST API documentation
├── DEPLOYMENT.md                      ← Deployment guide
├── production_readiness_report.md     ← Production validation report
├── PLATFORM_ANALYSIS.md               ← Platform design analysis
│
├── dashboard/                         ← Nginx Dashboard Frontend
	...
```

---

## Phase 1 Backend Runtime Findings

### 1. Backend Runtime Implementation Plan

Phase 1 should implement the runtime core only:
- `main.py` startup and FastAPI lifecycle
- `event_bus` SQLite pub/sub system
- ingestion queue worker and retry/DLQ handling
- `DfNetXThreatEngine` event processing pipeline
- `CorrelationEngine` incident creation
- `PredictionEngine` forecast persistence
- `InvestigationStudioEngine` async report scheduling
- `SOAREngine` playbook queue and audit log
- `EventStore` dashboard persistence store
- `/api/v1/*` route wiring for threat, prediction, investigation, incident, SOAR APIs, dashboard and observability probes

### 2. Evidence-Backed Component Mapping

- `main.py`:
  - has the exact startup sequence for Phase 1 orchestration in `lifespan()`
  - initializes `init_bus()`, engines, subscribers, rule reloader, connectors, and ingestion worker
- `dfnetx_core/event_bus/bus.py`:
  - implements `init_bus()` singleton initialization and guards `_get_db()`
  - provides `EventPublisher.publish()` and `EventSubscriber.subscribe()` for bus-driven event flow
- `dfnetx_core/event_bus/subscribers.py`:
  - wires raw event ingestion, alert generation, and correlated incident handling
  - connects prediction, investigation, correlation, event store, and SOAR triggers
- `dfnetx_core/event_bus/worker.py`:
  - starts the ingestion worker with retry + DLQ logic
  - `start_ingestion_worker()` and `stop_ingestion_worker()` are called by app startup/shutdown
- `dfnetx_core/threat_engine/engine.py`:
  - processes raw events, validates, normalizes, enriches, matches rules, builds alerts
  - persists raw/normalized events and detections into `EventStore`
  - evaluates suppression and dispatches response actions
- `dfnetx_core/threat_engine/correlation/correlation_engine.py`:
  - correlates alerts by IP/host/user/process/hash/MITRE and promotes incidents
  - persists correlation chains and incidents into `EventStore`
- `dfnetx_core/prediction_engine/engine.py`:
  - stores predictions to `predictions.db`
  - serves live and history forecast APIs
- `dfnetx_core/investigation_engine/engine.py`:
  - enqueues investigations asynchronously and saves generated reports
  - syncs investigation summaries into the central `EventStore`
- `dfnetx_core/response_engine/soar_engine.py`:
  - maintains worker threads, audit DB, and bus subscription for `soar.trigger`
  - exposes `execute_action()` and `get_status()`
- `dfnetx_core/storage/event_store.py`:
  - provides the persistent SQLite schema for raw events, alerts, incidents, predictions, investigations, timeline, audit, DLQ, correlation chains, assets, and health

### 3. Phase 1 Risk Findings

- `dfnetx_core/api/soar_routes.py` instantiates `SOAREngine()` at import time.
  - this is inconsistent with the intended `get_soar_engine()` singleton model used in `main.py`
  - it creates an EventBus subscriber before `init_bus()` and can block startup
- `dfnetx_core/threat_engine/engine.py` imports `SOAREngine` directly and constructs it in the threat engine.
  - this duplicates SOAR construction and undermines the shared runtime model
- Shutdown is incomplete:
  - `main.py` stops ingestion and investigation workers, but does not stop SOAR worker threads or EventSubscriber polling
- EventBus subscriber threads rely on `init_bus()` before they can safely start
- `EventStore` and `EventBus` both use SQLite with different concurrency strategies; Phase 1 should validate WAL and `busy_timeout` consistency

### 4. Phase 1 Required Deliverables

- Stable backend app startup with all engine singletons created after `init_bus()`
- Clean event ingestion path from HTTP/collector input to `EventStore`
- Alert publish and bus-driven subscriber processing
- Correlation incident generation and incident publish
- Prediction forecast persistence and query APIs
- Investigation enqueueing and report store persistence
- SOAR action queueing and audit log exposure
- Dashboard observability endpoints that query `EventStore`

### 5. Practical Next Step

- Standardize SOAR to use `get_soar_engine()` only
- Remove module-level `SOAREngine()` construction from `dfnetx_core/api/soar_routes.py`
- Add explicit shutdown for SOAR and subscriber threads
- Verify `init_bus()` is called before any `EventSubscriber` or `SOAREngine` creation
- Keep `EventStore` as the authoritative dashboard/persistence layer for Phase 1

---

## From: OBJECT_GRAPH.md

```
# DfNetX V10 — Object Ownership and Singletons

This document models the object ownership structures, class hierarchies, and singleton instances running in the memory space of the DfNetX FastAPI process.

---

## 1. Class Hierarchies & Contracts

### A. Threat Detection Rule Contracts
* **Base Class**: `dfnetx_core.rule_define_studio.studio.BaseRule` (abstract or inferred)
* **Concrete Rules**: Loaded dynamically from Rules Pack `.json` files and evaluated by the `DfNetXThreatEngine`.

### B. SOAR Remediation Providers
* **Contract/Abstract Class**: `dfnetx_core.response_engine.soar_engine.BaseSOARProvider` (defines `trigger_playbook` and `execute_action`)
* **Concrete Provider**: `SOAREngine` (implements the active playbook workers and logs details to `soar_audit.db`).

---

## From: BOOT_GRAPH.md

```
# DfNetX V10 — Startup & Lifecycle Graph

This document details the startup and shutdown procedures, active daemon threads, queue boundaries, and memory lifecycle mappings of the DfNetX process.

---

## 1. Startup Order & Initialization Logic

When Uvicorn launches the application (`uvicorn main:app`), the initialization sequence is as follows:

```
[Uvicorn Process Boot]
	│
	├── 1. Imports Router Modules & Triggers Module-level Constructors
	│      ├── Instantiates SOAREngine in soar_routes.py (triggers EventSubscriber error)
	│      └── Instantiates ConnectorRegistry in connector_routes.py
	│
	├── 2. Executes lifespans startup hook in main.py
	│      │
	│      ├── A. init_bus(settings.event_bus_db) (Creates SQLite bus schema)
	│      │
	│      ├── B. Instantiates EnginesState singletons:
	│      │      ├── DfNetXThreatEngine
	│      │      │      └── MLEngine (calls start_learning_worker() -> spawns ML thread)
	│      │      ├── PredictionEngine
	│      │      └── InvestigationStudioEngine (starts InvestigationWorker thread)
	│      │
	│      ├── C. Starts RuleReloader (spawns watchdog Observer OS monitoring thread)
	│      │
	│      └── D. Runs init_subscribers(engines)
	│             ├── Spawns EventSubscriber polling thread for "events.raw"
	│             ├── Spawns EventSubscriber polling thread for "alerts.generated"
	│             └── Spawns EventSubscriber polling thread for "incidents.correlated"
	│
	└── 3. Binds Socket interface (0.0.0.0:8000) and starts HTTP/WebSocket serving
```

---

## From: BOOT_BLOCKERS.md

```
# DfNetX V10 — Boot Blockers Registry

This document lists the specific code structures, config parameters, and environment states that act as blocker points during platform boot-up.

---

### Blocker 1: Module-level SOAREngine Instantiation (Import Race Condition)
* **Subsystem**: `event_bus` / `response_engine`
* **Trigger Point**: `dfnetx_core/api/soar_routes.py` Line 9 (`soar_engine = SOAREngine()`)
* **Underlying Blocker**: `SOAREngine.__init__()` attempts to create an `EventSubscriber` which queries `event_bus/events.db` before `init_bus()` is run by FastAPI's `lifespan` hook.
* **Impact**: Raises a `RuntimeError` or `sqlite3.OperationalError` during Python import module parsing. Uvicorn aborts the boot sequence.

---

## From: ISSUES.md

```
# DfNetX V10 — Engineering Audit Findings (Issues)

This document maps all architectural, logical, syntax, security, and integration issues discovered during our complete codebase and runtime verification audit.

---

## 1. Syntax Bugs & Typo Crashes

### Issue 1.1: Typo in `connector_routes.py` Offline Exception
- **File**: connector_routes.py
- **Code**: `raise HTTPException(staatus_code=503, detail="Connector Registry offline")`
- **Impact**: When the `ConnectorRegistry` is failing or offline, calling `/api/v1/connectors/` will crash the thread with a `TypeError` instead of returning a clean 503 error.

---

## From: FIX_PLAN.md

```
# DfNetX V10 — Remediation Plan (Fix Plan)

This document provides exact, actionable instructions and code modifications required to resolve all architectural, logical, and security issues identified in ISSUES.md.

---

### Fix: Correct `staatus_code` typo in `connector_routes.py`
- **Action**: Correct `staatus_code` to `status_code`.

### Fix: Defer SOAREngine instantiation; add `get_soar_engine()` lazy getter.

---

## From: FINAL_ARCHITECTURE_BIBLE.md

```
# DfNetX V10 — Final Architecture Bible & Engineering Reference

This consolidated master reference merges the System Map, Software Architecture, End-to-End Runtime Pipeline, Failure Tree, Remediation Sequence, and Verification Matrix of the DfNetX platform into a single unified engineering document.

---

## From: REMEDIATION_SEQUENCE.md

```
# DfNetX V10 — Dependency-Ordered Remediation Sequence

Key stages: Boot Recovery, Database Recovery, Core Engine Recovery, REST API Recovery, Collectors, Dashboard, WebSocket, Security, Regression Testing, Production Validation.

---

## From: EXECUTION_TIMELINE.md

```
# DfNetX V10 — System Execution Timeline

Phase 1: Infrastructure Initialization (0s - 5s)
Phase 2: Web Server (Nginx) Boot (5s - 8s)
Phase 3: Python FastAPI Boot (8s - 12s)
Phase 4: Collectors Initialized (12s - 15s)
Phase 5: Browser Dashboard UI Rendering (15s+)
```

---


## From: DEPLOYMENT.md

```
# DfNetX V7 — Deployment Guide

Prereqs: Docker, Docker Compose, optional .env. Build with `docker-compose up -d --build` and verify health endpoint `/api/v1/admin/health`.
```

---

## From: PRODUCTION_READINESS_REPORT.md

```
# DfNetX V10 Production Readiness and Release Engineering Report

Summary: Cleaned repository, validated 22/22 tests, verified ML engine tests, and documented production modifications.
```

---

## From: README.md

---

# DfNetX V10 — RUNTIME INTEGRATION SPECIFICATION REPORT

## Executive Summary

- Primary outcome: This Runtime Integration Specification defines concrete startup, runtime, and shutdown behavior for DfNetX V10 based on the repository implementation. It specifies deterministic ordering, lifecycle semantics, threading and database behavior, failure isolation expectations, and a verification checklist required for safe production operation.
- Key constraints: All runtime semantics are derived from existing code; no design or code changes are proposed. Where repository evidence is incomplete, the report marks verification gaps as "Unable to verify from current codebase."

---

## 1. Boot Sequence

Overview: Docker → Python runtime → FastAPI process → configuration load → ensure data directories → EventBus init → engine & store singletons → subscribers → background workers → routers registered → API listening.

Exact implementation order (from code):

- Container start: Docker starts the container and runs the process which loads Python and the application (invokes `main.py`).
- Python runtime & imports: `main.py` is executed; top-level imports happen (note: router modules are imported at module import time by `main.py`).
- Configuration and directories: `get_settings()` runs and `settings.ensure_dirs()` is executed (see `dfnetx_core/config/settings.py`).
- Default packs: `ensure_default_pack(settings.rules_dir)` runs before engines load rules.
- FastAPI app created with a `lifespan` context manager in `main.py`.
- Lifespan startup sequence (executed when the ASGI server starts the app):
	- `init_bus(settings.event_bus_db)` — EventBus SQLite file and schema created (`dfnetx_core/event_bus/bus.py`).
	- Instantiate engines: `DfNetXThreatEngine()`, `PredictionEngine()`, `InvestigationStudioEngine()` (see `main.py`).
	- Persistence + Correlation singletons: `get_event_store()` and `get_correlation_engine()` invoked.
	- Initialize subscribers: `init_subscribers(engines)` wires `EventSubscriber` instances (`dfnetx_core/event_bus/subscribers.py`).
	- Initialize SOAR: `get_soar_engine()` is invoked (lazy getter present in `dfnetx_core/response_engine/soar_engine.py`).
	- Start rule reloader thread: `RuleReloader.start()`.
	- Initialize connector registry and ingestion worker: `ConnectorRegistry()` and `start_ingestion_worker(engines.threat)`.
	- Attach `engines` to `app.state.engines` and yield to accept requests.

For every stage specify purpose, dependencies, initialization trigger, blocking conditions, failure conditions and recovery behaviour (summary):

- Docker → Python: Purpose — container runtime; Blocking — container runtime failure; Recovery — container restart according to orchestrator.
- Configuration & Dirs: Purpose — create `DATA_DIR` subpaths; Dependencies — filesystem; Blocking — permission/disk errors; Recovery — fix filesystem/permissions and restart.
- EventBus init: Purpose — create SQLite bus and mark `_initialized`; Blocking — must be done before subscribers/publishers use `_get_db()`; Failure — disk/permission error; Recovery — fix filesystem and restart.
- Engine instantiation: Purpose — create runtime singletons; Dependencies — EventStore, EventBus; Blocking — constructors that assume EventBus exist; Failure — import-time exceptions; Recovery — remove import-time side-effects or restart after fixing environment.
- Subscribers & Workers: Purpose — start polling threads and ingestion worker; Dependencies — EventBus initialized; Failure — thread startup/log errors; Recovery — restart process; prefer graceful shutdown and restart supervisor.

Note: The code contains both the intended safe ordering (EventBus init inside lifespan) and module-level instantiations that violate the ordering (e.g., `soar_engine = SOAREngine()` in `dfnetx_core/api/soar_routes.py`). This creates an import-time race described later.

---

## 2. Runtime Dependency Graph

- EventBus (`dfnetx_core/event_bus/bus.py`) is foundational: it must be initialized before subscribers and publishers use it. `init_bus()` creates the SQLite `events` table and sets `_initialized = True`.
- Threat Engine (`dfnetx_core/threat_engine/engine.py`) uses Normalizer, Enricher, ML engine, Rule Registry and writes to EventStore.
- Correlation Engine (`dfnetx_core/threat_engine/correlation/correlation_engine.py`) consumes alerts (via subscribers) and publishes incidents via `EventPublisher`.
- Prediction Engine persists forecasts to `predictions.db` (`dfnetx_core/prediction_engine/storage/prediction_store.py`) and is invoked by subscribers.
- Investigation Engine and SOAR consume incidents and high-severity alerts and may write to `investigations.db` and `soar_audit.db` respectively.

Implication: EventStore and EventBus are topologically upstream for many runtime behaviors; they must be healthy for normal operations.

---

## 3. Object Lifecycle Matrix

- EventBus: singleton module-level state in `dfnetx_core/event_bus/bus.py`. Created by `init_bus()`. Stateful (persistent SQLite file). No explicit close; per-operation connections used and closed.
- EventSubscriber/EventPublisher: created per-subscriber; `EventSubscriber.subscribe()` starts a background polling thread. `EventSubscriber.__init__()` reads max id (calls `_get_db()`), so construction requires EventBus initialized.
- DfNetXThreatEngine: singleton created in lifespan; stateful (rule cache, detectors, reloader). Reuses loaded rules and caches until process shutdown.
- CorrelationEngine: lazy singleton via `get_correlation_engine()`. Maintains in-memory buckets and starts a cleanup thread on creation.
- PredictionStore: created with `db_path` when used; connections opened per-call. Stateful on disk.
- SOAREngine: singleton pattern `get_soar_engine()` exists; however, the code also shows module-level instantiation in `dfnetx_core/api/soar_routes.py`, which can create SOAREngine at import time (creates worker threads and `EventSubscriber`).

Creation/Reuse/Destruction summary: most DB-backed components open short-lived connections for each operation; background worker threads are started on construction and are generally daemon threads that end on process exit unless explicitly stopped.

---

## 4. Engine Lifecycle Matrix

- Threat Engine
	- Initialization: `DfNetXThreatEngine()` in lifespan; loads rules via `RDFLoader` and `RDFRuleCache`.
	- Runtime dependencies: EventStore, ML Engine, suppression, rule registry.
	- Consumed events: normalized raw events (via ingestion worker calling `process_scef_event`).
	- Published events: alerts, audit logs; may write to EventStore and publish to EventBus via dispatchers.
	- Shutdown: reloader stopped; explicit shutdown not defined beyond process exit.

- Correlation Engine
	- Initialization: `get_correlation_engine()` lazy; loads persisted chains from EventStore if `persist_enabled`.
	- Consumed events: alerts (via `ingest_alert`).
	- Published events: `incidents.correlated` via `EventPublisher`.
	- Lifecycle: cleanup thread runs periodically; no explicit stop called in lifespan.

- Prediction Engine
	- Initialization: `PredictionEngine()` in lifespan.
	- Consumed events: alerts/incidents via subscribers.
	- Persistence: `PredictionStore.save()` writes forecasts to `predictions.db`.

- Investigation Engine
	- Initialization: `InvestigationStudioEngine()` in lifespan.
	- Consumed events: high/critical alerts, correlated incidents.
	- Published: stores investigation artifacts in investigations DB; triggers async jobs.

- SOAR
	- Initialization: `get_soar_engine()` available; but `dfnetx_core/api/soar_routes.py` also instantiates `SOAREngine()` at module import time.
	- Consumed events: `soar.trigger` (published by `sub_incidents` handler).
	- Workers: `self.playbook_queue` with worker threads.

- Explainability / Evidence / Narrative
	- Evidence generation and explainability runs inside `_build_alert()` and other synchronous engine code paths; any failures are caught and logged.

Failure isolation: engines generally catch exceptions during optional processing (e.g., explainability) and log them to allow the pipeline to continue.

---

## 5. EventBus Runtime

- Initialization: `init_bus(db_path)` creates directory, file, table and sets `_initialized = True` (`dfnetx_core/event_bus/bus.py`).
- Publisher: `EventPublisher.publish(topic, message)` inserts a JSON payload row into `events` table using per-call SQLite connection.
- Subscriber: `EventSubscriber.subscribe(topic, callback)` starts a daemon polling thread that queries `events` where `id > last_id` and invokes callback (preserves ordering by `id ASC`).
- Queue ownership: SQLite `events` table is the persisted queue; in-memory queues (e.g., ingestion queue) are used by workers (`dfnetx_core/event_bus/queue.py`).
- Message ordering: preserved by `id` auto-increment and `ORDER BY id ASC` in subscriber loops.
- Retry strategy and DLQ: no explicit DLQ or retry/backoff system in `bus.py`; subscribers log callback exceptions and continue polling; publishers log failures and return False.
- Backpressure: not implemented at the bus level; system relies on disk to persist events and on in-memory queue limits for ingestion.
- Graceful shutdown: subscribers have `stop()` and `running` flags; `main.py` stops ingestion worker and other subsystems in lifespan shutdown but does not explicitly stop every subscriber — some threads are daemon threads that exit on process termination.

---

## 6. Thread & Worker Model

Threads observed in code:
- Ingestion worker thread(s): created by `start_ingestion_worker()`.
- RuleReloader watcher thread: `RuleReloader.start()`.
- Correlation cleanup thread: `CorrelationEngine._cleanup_thread`.
- SOAR worker threads: created in `SOAREngine.__init__()` (daemon workers reading `self.playbook_queue`).
- EventSubscriber polling threads: created per subscription via `EventSubscriber.subscribe()`.
- ML online learning worker: started via `start_learning_worker()` in ML engine code.

Notes for each thread: owner, startup order (mostly created in lifespan after engine instantiation or on engine construction), shutdown order (ingestion worker stopped explicitly; reloader stopped; others rely on daemon behavior), failure behavior (exceptions are logged; no centralized restart supervisor provided), concurrency concerns (SQLite write contention, shared in-memory queues).

---

## 7. Request Lifecycle (end-to-end trace)

Trace of a single telemetry event to the dashboard UI (evidence-backed):

1) Collector posts raw telemetry to ingestion endpoint (e.g., `POST /api/v1/threat/events/ingest` implemented in `dfnetx_core/api/threat_routes.py`).
2) Ingestion worker or route handler enqueues event into ingestion queue and/or calls `engines.threat.process_scef_event()`.
3) `DfNetXThreatEngine.process_scef_event()` runs `TelemetryValidator.validate_event()`; invalid events cause `db.store_invalid_event()` and exit.
4) Normalizer: `EventNormalizer.normalize()` produces canonical event; stored via `db.store_normalized_event()`.
5) Rules evaluation: `RDFExecutor.execute_rule()` evaluates rules; `db.store_threat_detection()` logs per-rule execution.
6) Alert creation: `_build_alert()` collects ML inference, risk scoring, mitre mapping and builds the alert structure.
7) Alert dispatch: `ResponseDispatcher.dispatch_alert()` triggers response flows; alert stored in EventStore and published to EventBus topics (implicit by code paths).
8) Subscribers: `handle_alert()` (registered in `init_subscribers`) receives alert and calls `engines.correlation.ingest_alert()`, `engines.prediction.analyze_alert()` and may trigger `engines.investigation.trigger_investigation()` for high/critical alerts.
9) Correlation engine may promote incidents and publish `incidents.correlated` events; `handle_incident()` will run ML incident processing and persist incident and publish `soar.trigger` (which SOAR consumes).
10) Prediction engine persists forecasts to `predictions.db`.
11) Dashboard: frontend polls endpoints (`/api/v1/dashboard/alerts`, `/predictions`, `/metrics`) and opens WebSocket `/ws/live` implemented in `dfnetx_core/api/ws_routes.py` to receive push updates.

Object interactions: DB writes (EventStore/predictions/soar), synchronous engine calls, and async background subscribers/workers.

---

## 8. Database Runtime

- Databases used: EventBus DB (events table), EventStore DB (events/alerts/timeline/iocs), Prediction DB (`predictions.db`), SOAR audit DB (`soar_audit.db`), Investigations DB.
- Connection lifecycle: stores open short-lived SQLite connections per operation via `_connect()` and close them in finally blocks.
- Thread safety: per-call connections reduce cross-thread connection reuse; SQLite concurrency may still cause `SQLITE_BUSY` on concurrent writes; some stores enable WAL (e.g., `PredictionStore._connect()` sets `PRAGMA journal_mode=WAL`) while others do not — inconsistency impacts concurrency.
- Transactions: methods use single-statement transactions with `conn.commit()`; no multi-statement transaction coordinators were identified.
- Migrations: tables created with `CREATE TABLE IF NOT EXISTS` on store initialization; no dedicated migration framework found.
- Recovery: on corruption or locked DB, code logs errors and returns fallback empty results; manual DB recovery required.

---

## 9. Failure Recovery Matrix

- EventBus unavailable: import-time or pre-init subscriber creation calling `_get_db()` raises `RuntimeError` "EventBus not initialized. Call init_bus() first." Evidence: `EventSubscriber.__init__()` calls `_get_max_id()` which calls `_get_db()` (`dfnetx_core/event_bus/bus.py`), and `soar_engine` constructs an `EventSubscriber()` in `SOAREngine.__init__()`; `soar_routes.py` instantiates `SOAREngine()` at module import time.
- SQLite locked: concurrent writes may cause `SQLITE_BUSY`; code lacks systematic retry/backoff; mitigation requires WAL consistency and retry wrappers.
- Worker crash: background worker loops catch exceptions and continue, but if thread dies without supervision, no automatic restart.
- API unavailable: import-time exception (e.g., `SOAREngine()` raising) will prevent FastAPI from becoming ready; orchestrator must restart or developer must fix import-time side effects.

Automatic vs manual recovery and data integrity impacts are listed per scenario; the report marks where code already handles failures (e.g., warning logs and continue) vs where manual intervention is required.

---

## 10. Feature Flag Strategy

- Suggested runtime feature flags (environment-driven): `ENABLE_EVIDENCE_GRAPH`, `ENABLE_EXPLAINABILITY`, `ENABLE_NARRATIVE_ENGINE`, `ENABLE_SOAR`, `ENABLE_CONTEXT_ENRICHMENT`, `ENABLE_THREAT_INTEL`.
- For each: purpose, default (on), dependencies, safe-disable behavior (disable optional processing and ensure code paths are guarded). The repository does not include a formal feature flag framework; flags would be implemented via `get_settings()` environment checks.

---

## 11. Observability Strategy

- Health & readiness endpoints: `/ready`, `/metrics`, and `/api/v1/dashboard/status` exist; these should assert EventBus and EventStore readiness.
- Engine health: `SOAREngine.get_status()` exists; Threat/Correlation/Prediction engines expose metrics via EventStore logs and metrics engine.
- Worker health: use queue depths and worker thread liveness; attach metrics for `playbook_queue.qsize()` and ingestion queue length.
- EventBus health: expose `get_topic_stats()` and `_initialized` state.
- Logging & tracing: use structured logging with module loggers (e.g., `dfnetx.event_bus`, `dfnetx.threat_engine`). No distributed tracing (e.g., OpenTelemetry) found in repository.

---

## 12. Shutdown Sequence

- Order implemented in `main.py` lifespan: call `stop_ingestion_worker()`, `engines.investigation.shutdown()`, `engines.reloader.stop()`, `stop_learning_worker()` for ML, then process exit. Some background threads are daemonized and rely on process exit.
- Queue draining: ingestion worker stopped explicitly; other queues (SOAR playbook queue) are not explicitly drained in code.
- DB flush: commits are per-method; no global flush required.

Data consistency guarantee: writes committed per method; to ensure complete draining, ingestion worker should be drained before final shutdown (not fully enforced by existing code).

---

## 13. Runtime Verification Checklist

- Boot order: confirm `settings.ensure_dirs()` then `init_bus()` executed before subscribers run.
- Engine initialization: confirm `DfNetXThreatEngine.reload_rules()` logged rules loaded.
- Worker startup: verify ingestion worker and SOAR workers are active.
- Database readiness: `get_event_store().get_metrics()` returns coherent values.
- EventBus readiness: verify `init_bus()` log and `get_topic_stats()` returns expected shapes.
- API readiness: `/openapi.json`, `/metrics`, `/api/v1/dashboard/metrics` return 200.

---

## 14. Production Readiness Assessment

- Strengths: modular engine separation, persisted EventBus, Pydantic-based API models, clear startup lifespan in `main.py`.
- Risks: import-time side-effects (module-level `SOAREngine()`), lack of thread supervisors, inconsistent SQLite WAL settings, no DLQ for event bus.

Minimum operational actions before production: ensure no import-time subscribers or engine instantiation before `init_bus()` and add operational checks for DB permissions, disk space, and thread liveness.

---

## 15. Verification Gaps (Unable to verify from current codebase)

- Orchestrator-specific startup timing (k8s/Docker Compose policies) and external network conditions.
- Runtime metrics integration with external monitoring systems (Prometheus/OTel) — not present in repo.

---

If you would like, I can now produce a concise remediation checklist (exact code locations and suggested minimal changes to remove the import-time issue and improve shutdown/thread supervision) or a one-page operational runbook with commands and log queries for verification. No changes will be made without your approval.


```
# DfNetX Command Center

Turning Security Events into Actionable Intelligence
```

---

End of aggregated selection. For the complete set of repository documentation, open the individual files listed in the Table of Contents at the top of this file.

