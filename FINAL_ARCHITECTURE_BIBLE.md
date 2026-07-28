# DfNetX V10 — Final Architecture Bible & Engineering Reference

This consolidated master reference merges the System Map, Software Architecture, End-to-End Runtime Pipeline, Failure Tree, Remediation Sequence, and Verification Matrix of the DfNetX platform into a single unified engineering document.

---

## SECTION 1: ARCHITECTURAL DESIGN & RECONSTRUCTION

DfNetX is an AI-powered Mini SOC platform written in Python using FastAPI, Uvicorn, and in-process background daemon threads.

### 1. High-Level Architecture Topology

```mermaid
graph TD
    %% Boundaries & Interfaces
    Browser([Analyst Browser]) <-->|HTTPS / WebSockets| Nginx[Nginx Dashboard Proxy: 80]
    nginx_proxy[Nginx Proxy] <-->|Proxy Port 8000| Core[FastAPI dfnetx-core: 8000]
    
    %% Ingest Logs
    Suricata[Suricata IDS] -->|eve.json| S_Col[suricata-collector]
    WazuhAgent[Wazuh Agent] -->|logs| WazuhMgr[Wazuh Manager]
    WazuhMgr -->|alerts.json| W_Col[wazuh-collector]
    
    S_Col -->|HTTP POST| Core
    W_Col -->|HTTP POST| Core
    
    %% In-process Event Pipeline
    Core -->|Publish| Bus[(SQLite Event Bus)]
    Bus -->|Subscriber: Raw Event| Threat[DfNetX Threat Engine]
    
    Threat -->|Process / Apply Rules| Rules[(Rules Pack JSON)]
    Threat -->|Extract Features| ML[ML Engine Scorer]
    ML -->|Risk Score / Classify| Threat
    
    Threat -->|Generate Alert| Bus
    Bus -->|Subscriber: Alert| Predict[Prediction Engine]
    Bus -->|Subscriber: Alert| Correlate[Correlation Engine]
    
    %% Storage
    Threat -->|Write Alerts| EventStore[(SQLite events.db)]
    Predict -->|Write Forecast| PredStore[(SQLite predictions.db)]
    Correlate -->|Write Incidents| EventStore
    
    %% Remediation & Reports
    Correlate -->|Publish Correlated Incident| Bus
    Bus -->|Subscriber: Incident| Investigation[Investigation Studio]
    Bus -->|Subscriber: Incident| SOAR[SOAR Response Engine]
    
    Investigation -->|Spawns Job| JobQueue[(SQLite investigations.db)]
    JobQueue -->|Worker Thread| AI[AI Layer: GPT-4o / Gemini]
    AI -->|Write Report| EventStore
    
    SOAR -->|Worker Queue| Remediation[Simulated Playbooks]
    Remediation -->|Write Audits| SoarStore[(SQLite soar_audit.db)]
```

### 2. Physical Layout & Key Modules Directory

- **`dfnetx_core/config/settings.py`**: Config settings loader.
  - *Evidence*: Class `Settings` inherits from Pydantic `BaseSettings`.
  - *Validation*: **Verified by Code & Runtime** (parsed at boot).
- **`dfnetx_core/storage/event_store.py`**: SQLite EventStore database manager.
  - *Evidence*: Class `EventStore` handles SQLite operations for raw logs, alerts, and incidents.
  - *Validation*: **Verified by Code & Runtime** (verified by unit test `test_correlation_persist.py`).
- **`dfnetx_core/event_bus/bus.py`**: SQLite Pub/Sub message broker.
  - *Evidence*: Classes `EventPublisher` and `EventSubscriber`.
  - *Validation*: **Verified by Code & Runtime** (verified by integration tests).
- **`dfnetx_core/threat_engine/engine.py`**: Central Threat Engine scanner.
  - *Evidence*: Class `DfNetXThreatEngine` runs rules and ML.
  - *Validation*: **Verified by Code & Runtime** (verified by unit test `test_e2e_pipeline.py`).
- **`dfnetx_core/prediction_engine/engine.py`**: Prediction Engine forecaster.
  - *Evidence*: Class `PredictionEngine` computes Markov chain attack paths.
  - *Validation*: **Verified by Code & Runtime** (verified by test suite `test_dfnetx_v8.py`).
- **`dfnetx_core/response_engine/soar_engine.py`**: Active Playbooks responder.
  - *Evidence*: Class `SOAREngine` executes active responses and audits logs to `soar_actions`.
  - *Validation*: **Verified by Code & Runtime** (verified by unit test `test_soar_engine.py`).

---

## SECTION 2: END-TO-END RUNTIME LOG PIPELINE

The path of threat data is processed dynamically across the following pipeline stages:

### Ingestion & Normalization
1. **Collectors Tail Log**: `suricata-collector` and `wazuh-collector` read raw sniffer alerts (`eve.json` / `alerts.json`) and POST them to FastAPI at `/api/v1/threat/events/ingest`.
2. **Canonical Mapping**: FastAPI parses the payload and calls `EventNormalizer.normalize()`. The raw log is normalized into a `CanonicalEvent` schema and stored in `raw_events` table in `events.db`.
3. **Bus Publishing**: The normalized `CanonicalEvent` is serialized and published to the SQLite event bus on the `"events.raw"` topic.

### Threat Scanning & Alert Generation
4. **Threat Engine Consumption**: The subscriber loop thread `"events.raw"` retrieves the event and calls `DfNetXThreatEngine.process_scef_event()`.
5. **ML Risk Inference**: The threat engine extracts 26 telemetry features and queries the `MLEngine` risk model for inference (`RiskScorer.predict()`), retrieving risk scores and threat tactic classifications.
6. **Alert Storage**: If a rules signature matches or ML risk exceeds thresholds, a new threat `Alert` is generated, saved to the `alerts` table in `events.db`, and published to `"alerts.generated"`.

### Correlation, Forecasting, and Active Response
7. **Correlation Bucket Ingestion**: `CorrelationEngine` consumes the alert from `"alerts.generated"`. It groups alerts by correlation keys (e.g. `source_ip`). If alerts count >= 3 within 5 minutes, it promotes the bucket to a **Correlated Incident**, saves it to `events.db`, and publishes to `"incidents.correlated"`.
8. **Forecasting**: `PredictionEngine` consumes the alert, updates the attacker's `AttackPath`, and stores forecasts in `predictions.db`.
9. **Remediation & SOAR**: `SOAREngine` consumes the incident and triggers playbooks (e.g. `block_attacker` or `notify_soc`), logging actions to `soar_audit.db`.
10. **Report Builder**: `InvestigationStudioEngine` consumes the incident, adds it to the report queue, prompts the AI Layer (GPT-4o or Gemini), and writes incident reports to `investigations.db`.
11. **Dashboard WebSocket Stream**: FastAPI broadcaster checks the database alerts table. New alerts or metrics are instantly pushed to the analyst browser via WebSocket `/ws/live`.

---

## SECTION 3: SYSTEM FAILURE TREES

This section catalogs the ten critical operational failure domains of the platform:

1. **Boot Failure Tree**: Env settings errors (`ValidationError`), database initialization errors (`sqlite3.OperationalError` due to unwritable paths), or module-level import race conditions (e.g. SOAREngine initialized before `init_bus()`) block startup.
2. **Runtime Failure Tree**: Subscriber loops thread crash halts event routing, or OOM crashes the container.
3. **API Failure Tree**: Typo exceptions (e.g. `staatus_code=503` in `connector_routes.py`) convert simple registry timeouts into unhandled HTTP 500 errors.
4. **Database Failure Tree**: Multi-threaded writes crash with `database is locked` OperationalErrors.
5. **Thread Failure Tree**: Watchdog Observer thread crash stops rule hot-reloading.
6. **EventBus Failure Tree**: SQLite connection leaks exhaust handles, causing publisher/subscriber loops to stall.
7. **Docker Failure Tree**: Unreachable Docker Desktop daemon blocks compose containers from spawning.
8. **Network Failure Tree**: Bridge network IP address conflicts block collectors from posting alerts.
9. **Collector Failure Tree**: File not found errors prevent collectors from tailing logs.
10. **WebSocket Failure Tree**: Client connection breaks stall real-time updates.

---

## SECTION 4: DEPLOYMENT REMEDIATION SEQUENCE

Fixes must be executed in strict dependency order, resolving boot blockers before downstream components are touched.

### STAGE 0: Runtime Evidence Collection
* Verify environment files, python version, and access permissions.

### STAGE 1: Boot Recovery
* **Fix 1.1: Defer SOAREngine Instantiation (P0 Blocker)**
  - *Action*: Defer instantiation to lazy-initializer function `get_soar_engine()`.
  - *Risk*: Negligible.
  - *Files*: `soar_routes.py` and `soar_engine.py`.
* **Fix 1.2: Correct `staatus_code` Typo (P1 Blocker)**
  - *Action*: Correct `staatus_code` to `status_code` in `connector_routes.py` Line 10.

### STAGE 2: Database Recovery
* **Fix 2.1: Enable WAL Mode & Increase SQLite Timeout (P1)**
  - *Action*: Update connection pool setup in `event_store.py` to enable WAL mode.

### STAGE 3: Core Engine Recovery
* **Fix 3.1: Register RuleTester Singleton in Lifespan Startup (P1)**
  - *Action*: Initialize `engines.rule_tester = RuleStudio(settings.rules_dir)` in `main.py`.

### STAGE 4: REST API Recovery
* **Fix 4.1: Connect predictions API to PredictionStore (P1)**
  - *Action*: Update `dashboard_routes.py` to query `predictions.db` via `PredictionStore`.

### STAGE 5: Collectors
* Verify collector script tail execution.

### STAGE 6: Dashboard
* **Fix 6.1: Add fetchCorrelations() to Dashboard Polling (P2)**
  - *Action*: Update `dashboard/index.html` main overview polling to call `fetchCorrelations()`.

### STAGE 7: WebSocket
* Verify live WebSocket drop recovery.

### STAGE 8: Security
* **Fix 8.1: Inject RBAC dependencies on Router endpoints (P1)**
  - *Action*: Inject `Depends(require_soc_analyst)` and `Depends(require_admin)` wrappers into routes.

### STAGE 9: Regression Testing
* Run pytest validation scripts (`python -m pytest`).

### STAGE 10: Production Validation
* Run live endpoints script check (`python validation/test_dfnetx_v7.py`).

---

## SECTION 5: SYSTEM VERIFICATION & VALIDATION MATRIX

| Subsystem Name | Boot Check | Runtime Check | Thread Check | Database Check | Queue Check | REST Check | WebSocket Check | Frontend Check | Docker Check | Collector Check |
|---|---|---|---|---|---|---|---|---|---|---|
| **Config & Settings** | Class parses env | Cache matches key | None | None | None | None | None | None | Secrets mapped | None |
| **EventStore (DB)** | File exists check | Conn opens | Connection pool | Read/write test | None | None | None | None | Volume mounts | None |
| **EventBus** | Schema generated | Publisher test | Polling thread | Transaction check | SQL rows query | None | None | None | Volume mounts | None |
| **Normalization** | imports models | normalization test | None | None | None | None | None | None | None | None |
| **Threat Engine** | Load rules pack | Trigger alert | Observer running | Query alerts table | None | Ingest HTTP post| Alert broadcast | Feed updates | Container up | Logs tails |
| **Prediction Engine** | Load graph/maps | Generate forecast | None | predictions.db | learning queue | `/forecast` endpoint| Forecast updates | Widget updates | Container up | None |
| **Correlation Engine** | Load active chains | Promote incident | cleanup loop | write incidents table | None | `/correlated` | Incident broadcast | Widget updates | Container up | None |
| **SOAR Engine** | Defer init check | Playbook execution| Workers running | soar_audit.db | playbook queue | `/soar/audit` | None | Log audit view | Container up | Active response |
| **Investigation** | Studio init | AI summary test | Worker running | investigations.db | job queue | `/generate/{ip}` | None | PDF download | Container up | None |
| **AI Layer** | check providers | generate text | None | None | None | None | None | Summary render | Keys configured | None |
| **Connector Framework**| discover mods | enrich IP lookup | None | None | None | `/connectors/` | None | Config toggle | None | None |
| **Rule Studio** | compile default | hot reload test | Observer running | None | None | `/rules/test` | None | Rule editor CRUD| None | None |
| **Suppression** | read whitelists | check suppression | None | events.db | None | `/suppressions` | None | Whitelist view | None | None |
| **Collectors** | check input log | tail poll loop | Main thread | None | None | POST endpoint | None | None | Read-only volumes| Log tails |
| **Dashboard UI** | Server boots | Route handlers | Uvicorn ASGI | Read tables | WS queues | Gateway proxy | `/ws/live` hand| Page interactive | Network bridge | Collector streams |
