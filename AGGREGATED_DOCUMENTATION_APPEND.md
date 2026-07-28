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
