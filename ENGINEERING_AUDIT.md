# DfNetX V10 — Full Engineering Audit Report

This consolidated report compiles all sections of the engineering audit for the DfNetX platform, including the System Map, System Architecture and Data Flows, Connection Graph and Interfaces, Detailed Audit Findings (Issues), and the corresponding Remediation Plan (Fix Plan).

---

# SECTION 1: SYSTEM MAP

This section provides a comprehensive mapping of the directory structure, packages, services, containers, APIs, WebSockets, schedulers, collectors, databases, and configuration assets within the DfNetX platform.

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
│   ├── index.html                     ← Main HTML UI (contains all CSS/JS blocks)
│   ├── nginx.conf                     ← Reverse-proxy reverse routes config
│   └── js/
│       └── dashboard.js               ← Empty file (all JS is inline in index.html)
│
├── suricata/                          ← Suricata IDS rules and yaml configurations
│   ├── suricata.yaml                  ← Sniffer setup yaml config
│   ├── rules/
│   │   ├── 01_local.rules             ← Local test detection signatures
│   │   ├── 02_web.rules               ← HTTP vulnerability rules
│   │   ├── 03_recon.rules             ← Nmap / port scanning signatures
│   │   ├── 04_exploit.rules           ← RCE / injection attack signatures
│   │   ├── 05_malware.rules           ← Malware payload signatures
│   │   ├── 06_bruteforce.rules        ← SSH/FTP credential stuffing signatures
│   │   ├── 07_dns.rules               ← DNS tunneling signatures
│   │   ├── 08_tls.rules               ← SSL/TLS handshake rules
│   │   ├── 09_protocol.rules          ← Unusual protocol usage rules
│   │   └── 10_c2.rules                ← Command & Control beacons signatures
│   └── validators.py                  ← Suricata rules syntax validator
│
├── validation/                        ← System validation / test scripts
│   ├── test_asset_context.py          ← Test asset-risk profiling
│   ├── test_correlation_persist.py    ← Test correlation chain DB reload
│   ├── test_e2e_pipeline.py           ← Test log -> normalization -> alert ingest
│   ├── test_engineering_audit.py      ← Test queue backpressure / worker crash / DLQ
│   ├── test_queue_retry.py            ← Test message visibility / retry logic
│   ├── test_dfnetx_v7.py             ← Live endpoints test validation suite
│   ├── test_dfnetx_v8.py             ← In-line core integration test suite
│   └── test_soar_engine.py            ← Test soar playbook queueing and audit logs
│
└── dfnetx_core/                      ← Backend Core
    ├── ai_layer/
    │   ├── provider.py                ← AI provider factory (GPT-4o / Gemini-1.5-flash / Dummy)
    │   └── tasks.py                   ← Executive summary & report text generator
    ├── api/
    │   ├── admin_routes.py            ← Platform health, token generation
    │   ├── connector_routes.py        ← External feeds and enrichment
    │   ├── dashboard_routes.py        ← Primary dashboard data endpoints
    │   ├── incident_routes.py         ← Incident assign / close / export APIs
    │   ├── investigation_routes.py    ← Background investigation manual triggers
    │   ├── prediction_routes.py       ← Attack forecasting history and path APIs
    │   ├── rule_routes.py             ← Rule studio CRUD and test endpoints
    │   ├── soar_routes.py             ← Remediator logs and trigger APIs
    │   ├── suppression_routes.py      ← Suppress list CRUD endpoints
    │   ├── threat_routes.py           ← Stream ingestion routes
    │   └── ws_routes.py               ← WebSocket `/ws/live` broadcaster
    ├── collectors/
    │   ├── suricata_collector.py      ← tails eve.json -> forwards alerts
    │   └── wazuh_collector.py         ← tails alerts.json -> deduplicates -> forwards alerts
    ├── config/
    │   └── settings.py                ← Central environment variables config
    ├── connector_framework/
    │   ├── base_connector.py          ← Connector abstract class
    │   ├── registry.py                ← Dynamic modules loader & manager
    │   └── connectors/                ← Enrichment connectors ( AbuseIPDB, GeoIP, Shodan, VirusTotal, etc.)
    ├── enrichment/
    │   ├── mitre_mapper.py            ← maps rule techniques
    │   └── threat_intel.py            ← enriches indicators
    ├── event_bus/
    │   ├── bus.py                     ← SQLite pub/sub bus implementation
    │   ├── queue.py                   ← Queue message broker
    │   ├── worker.py                  ← Consumer loop handling DLQ & retries
    │   └── subscribers.py             ← Pub/sub event wires and subscriptions
    ├── investigation_engine/
    │   ├── reporting/                 ← PDF / JSON report builder
    │   ├── storage/                   ← sqlite report manager
    │   └── queue/                     ← background job scheduler & worker
    ├── metrics/
    │   └── metrics_collector.py       ← latency & count trackers
    ├── ml_engine/
    │   ├── engine.py                  ← MLEngine orchestrator
    │   ├── inference.py               ← RiskScorer & ThreatClassifier predict
    │   ├── online_learning.py         ← Background training thread
    │   ├── feature_pipeline.py        ← extracts 26 feature vectors
    │   └── model_registry.py          ← registry database manager
    ├── normalization/
    │   ├── normalizer.py              ← Normalization plugin router
    │   ├── plugins.py                 ← Normalizers for Wazuh, Suricata, Sysmon, Zeek
    │   └── schema.py                  ← CanonicalEvent pydantic model definition
    ├── prediction_engine/
    │   ├── engine.py                  ← PredictionEngine wrapper
    │   ├── models/
    │   │   ├── attack_graph.py        ← MITRE DAG knowledge graph
    │   │   ├── attack_path.py         ← Attack path registry
    │   │   ├── markov_chain.py        ← Markov transition probability
    │   │   └── mitre_campaign_patterns.py ← Campaign classifier
    │   ├── services/
    │   │   └── prediction_service.py  ← Orchestrates path & predictions
    │   └── data/
    │       ├── mitre_technique_map.json   ← Tech ID to stage map
    │       └── markov_transitions.json    ← Transition weights
    ├── response_engine/
    │   ├── soar.py                    ← legacy mapping
    │   └── soar_engine.py             ← Playbooks worker and log audit
    ├── rule_define_studio/
    │   ├── default_pack.py            ← default rules pack compiler
    │   ├── hot_reload.py              ← filesystem watcher and trigger
    │   └── studio.py                  ← Custom rules database CRUD
    ├── storage/
    │   └── event_store.py             ← Central database helper (events.db)
    └── suppression/
        └── suppression_engine.py      ← checks IP, rule and window blocks

```

## 2. Docker Containers Mapping

The following 8 service containers are orchestratable via the root `docker-compose.yml`:

| Service Name | Container Name | Base Image | Purpose | Network | Mapped Ports | Mapped Volumes |
|---|---|---|---|---|---|---|
| **dvwa-db** | `dfnetx-dvwa-db` | `mysql:5.7` | Private database for DVWA | `dvwa-net` | None | `dvwa-db-data` |
| **dvwa** | `dfnetx-dvwa` | `ghcr.io/digininja/dvwa:latest` | Vulnerable attack target application | `dvwa-net` | `8080:80` | None |
| **suricata** | `dfnetx-suricata` | `jasonish/suricata:latest` | Sniffs target DVWA traffic | `service:dvwa` | None | `suricata-logs`, custom configurations |
| **wazuh-manager** | `dfnetx-wazuh` | `wazuh/wazuh-manager:4.7.5` | Aggregates endpoint agent data | `dfnetx-net` | `1514/udp`, `1515`, `514/udp`, `55000` | `wazuh-logs`, `wazuh-data`, `wazuh-etc` |
| **dfnetx-core** | `dfnetx-core` | Build from root (Python) | Host FastAPI main application | `dfnetx-net` | `8000:8000` | `dfnetx-data`, mounts source directory |
| **suricata-collector** | `dfnetx-suricata-collector` | Build from root (Python) | Collector forwarding Suricata logs | `dfnetx-net` | None | `suricata-logs` (Read-Only) |
| **wazuh-collector** | `dfnetx-wazuh-collector` | Build from root (Python) | Collector forwarding Wazuh logs | `dfnetx-net` | None | `wazuh-logs` (Read-Only) |
| **dashboard** | `dfnetx-dashboard` | `nginx:alpine` | Nginx serving frontend UI | `dfnetx-net` | `80:80` | `./dashboard` assets, config |

## 3. Database Mapping

All databases in the platform utilize SQLite. The list of persistent files (located inside `DATA_DIR` on disk, typically `/data/` inside containers) is:

| Database File | Class / Engine Name | Path Schema | Core Tables | Mapped Purpose |
|---|---|---|---|---|
| **events.db** | `EventStore` | `/data/events/events.db` | `raw_events`, `alerts`, `iocs`, `mitre`, `timeline`, `prediction`, `investigation`, `incidents`, `assets`, `users`, `invalid_events`, `normalized_events`, `threat_detections`, `correlation_chains`, `collector_health`, `audit_logs`, `dlq_events` | Primary data source for the frontend dashboard widgets. |
| **event_bus/events.db** | `EventPublisher` / `EventSubscriber` | `/data/event_bus/events.db` | `events` | Temporary buffer/message broker for the internal event queue. |
| **predictions.db** | `PredictionStore` | `/data/predictions/predictions.db` | `predictions` | Store for composite campaign and compromise forecasts generated by the Prediction Engine. |
| **investigations.db** | `ReportStore` / `CaseStore` | `/data/investigations/investigations.db` | `reports`, `cases` | Contains details of completed automated investigation reports and caseworker ticket metadata. |
| **soar_audit.db** | `SOAREngine` | `/data/investigations/soar_audit.db` | `soar_actions` | Holds records of triggered remediation actions (e.g. block IP, isolate host). |
| **registry.db** | `ModelRegistry` | `/data/ml_engine/registry.db` | `model_registry`, `model_evaluation_runs`, `model_approvals` | Contains registry metadata for active and candidate ML model weight files. |

## 4. Configuration Mapping

Configuration values are sourced from:
1. **.env file**: Local environment variables (API keys, ports, active routes, auth settings).
2. **settings.py**: FastAPI's centralized `Settings` class that parses environment variables and resolves Docker Secrets paths (located at `/run/secrets/`).
3. **suricata.yaml**: Tells Suricata which network interfaces to capture (`eth0` inside DVWA namespace) and where to write JSON output (`/var/log/suricata/eve.json`).
4. **nginx.conf**: Mapped inside Nginx to proxy API calls (`/api/v1/` and `/ws/`) to the backend container (`http://dfnetx-core:8000`).
5. **mitre_technique_map.json / markov_transitions.json**: Maps MITRE technique IDs to attack stages and contains stage transition probability weights.
6. **playbooks.json**: Contains remediation steps used by the automated investigation report builder.
7. **assets.yaml**: Static mapping of network assets used by the threat scoring calculator.

---

# SECTION 2: ARCHITECTURE AND DATA FLOWS

This section details the software architecture, runtime dependencies, and end-to-end data pipeline flow of the DfNetX platform.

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

## 2. End-to-End Pipeline & Data Flows

### Flow A: Log Ingestion & Threat Detection (Raw -> Alert)
1. **Generation**:
   - Traffic passing through the target container `dvwa` triggers security rules in `Suricata`.
   - Host level events (process spawning, registry updates) are recorded by Sysmon or Wazuh agents and sent to the `Wazuh Manager`.
2. **Collection**:
   - `suricata-collector` tails `/var/log/suricata/eve.json`.
   - `wazuh-collector` tails `/var/ossec/logs/alerts/alerts.json`.
   - The collectors parse raw logs and format them into an ingestion payload containing a `X-API-Key` header.
3. **Ingestion**:
   - Collectors POST the parsed payload to FastAPI at `/api/v1/threat/events/ingest`.
   - FastAPI Normalizer maps the raw log dynamically to a `CanonicalEvent` pydantic model schema and stores it in the `raw_events` database.
4. **Publishing**:
   - The normalised `CanonicalEvent` is serialized and published to the in-process SQLite message queue on the `events.raw` topic.
5. **Processing**:
   - The `DfNetXThreatEngine` subscriber thread receives the message.
   - It runs the event through the active threat rules pack.
   - The engine extracts 26 telemetry features and queries the `MLEngine` risk model for inference.
   - If a rule condition matches or ML risk passes thresholds, a new threat `Alert` is generated and published back to the bus on the `events.alerts` topic. It is also persisted in the central `events.db` `alerts` table.

### Flow B: Correlation, Forecasting & Remediation (Alert -> Incident -> Response)
1. **Correlation**:
   - The `CorrelationEngine` subscriber thread consumes the new `Alert` from the `events.alerts` topic.
   - It matches the alert against active buckets using correlation keys (`source_ip`, `hostname`, `username`, `hash`).
   - If the alert count >= 3 or different telemetry sources (Suricata + Wazuh) appear in the bucket within a 5-minute sliding window, the bucket is promoted to a **Correlated Incident**.
   - The promoted incident is saved to `events.db` and published to `incidents.correlated`.
2. **Forecasting**:
   - The `PredictionEngine` subscriber thread consumes the new `Alert` from `events.alerts`.
   - It updates the attacker's `AttackPath` and feeds it through Markov chains and campaign classifiers to predict the attacker's next move and overall compromise probability.
   - The prediction forecast is stored in `predictions.db`.
3. **Investigation & SOAR**:
   - The `InvestigationStudioEngine` subscriber thread consumes the promoted incident from `incidents.correlated` and adds it to the background job queue.
   - An asynchronous worker thread pulls the job, aggregates related alerts, queries the AI layer (GPT-4o or Gemini) for threat narratives and remediation advice, and writes the report to `investigations.db`.
   - Concurrently, the `SOAREngine` subscriber thread consumes the incident and triggers playbooks (e.g. `block_attacker` or `notify_soc`). Actions are logged to `soar_audit.db`.

### Flow C: Dashboard UI Updates
1. **Polled Updates**:
   - The dashboard frontend polls REST API endpoints (`/api/v1/dashboard/top-attackers`, `/api/v1/dashboard/predictions`, etc.) every 10 seconds to fetch and render aggregate widgets.
2. **Real-time Broadcast**:
   - When users open the Overview screen, a WebSocket connection is established to `/ws/live`.
   - The FastAPI broadcaster thread watches the SQLite event bus and database. As new events, alerts, or metrics occur, they are instantly pushed as JSON frames to the browser, updating charts and feed tables in real-time.

## 3. Critical Runtime Dependencies

- **SQLite Databases**: Must be writable by the backend application process. Under Docker, the volume `/data` must have correct read/write permissions.
- **FastAPI / Uvicorn**: Runs as a single process. Internal engines (Threat, Prediction, Correlation, SOAR, Investigation) execute as **background daemon threads** within the same python memory space, sharing state.
- **Network Bridges**:
  - `dvwa-net`: Connects `dvwa` and `dvwa-db`.
  - `dfnetx-net`: Connects `dfnetx-core`, Nginx dashboard, and collectors.
  - Suricata runs in `host` or `service:dvwa` mode to capture its raw network packets.
- **AI Keys**: `OPENAI_API_KEY` and `GEMINI_API_KEY` environment variables. If missing, the AI layer falls back gracefully to a Dummy provider, using pre-configured mock templates.

---

# SECTION 3: CONNECTION GRAPH AND INTERFACE REFERENCE

This section maps all interfaces, ports, API routes, and configuration variables that link the components of the DfNetX platform.

## 1. Network Interfaces & Ports Map

The table below outlines the network sockets listening on the host and within the Docker networks:

| Port | Protocol | Binding Source | Binding Destination | Description / Purpose |
|---|---|---|---|---|
| **80** | TCP | Host Interface (`0.0.0.0`) | `dashboard` (Nginx) | Frontend Dashboard web interface |
| **8000** | TCP | `dfnetx-core` / Host | Internal | FastAPI backend REST API and WebSockets server |
| **8080** | TCP | Host Interface (`0.0.0.0`) | `dvwa` | Target vulnerable application (DVWA) |
| **1514** | UDP | Host Interface (`0.0.0.0`) | `wazuh-manager` | Wazuh agent secure communication |
| **1515** | TCP | Host Interface (`0.0.0.0`) | `wazuh-manager` | Wazuh agent registration |
| **514** | UDP | Host Interface (`0.0.0.0`) | `wazuh-manager` | Syslog listener for network devices |
| **55000** | TCP | Host Interface (`0.0.0.0`) | `wazuh-manager` | Wazuh Manager REST API |

## 2. API Reference & Routing Matrix

All backend routing prefix is `/api/v1`.

### A. Dashboard & Metrics Endpoints (`dashboard_routes.py`)
- `GET /api/v1/dashboard/metrics` — Aggregate stats (events, alerts, risk).
- `GET /api/v1/dashboard/events` — Paginated list of raw events.
- `GET /api/v1/dashboard/alerts` — Paginated list of threat alerts.
- `GET /api/v1/dashboard/correlated` — List of promoted correlation incidents.
- `GET /api/v1/dashboard/predictions` — Retrieves forecast path analysis records.
- `GET /api/v1/dashboard/investigations` — Fetches list of generated AI reports.
- `GET /api/v1/dashboard/timeline` — Unified incident timeline stream.
- `GET /api/v1/dashboard/top-attackers` — Attackers sorted by severity count.
- `GET /api/v1/dashboard/top-targets` — Targets sorted by severity count.
- `GET /api/v1/dashboard/search` — Search logs by keywords.
- `GET /api/v1/dashboard/assets` — Network assets and risk context list.
- `GET /api/v1/dashboard/users` — Case analyst accounts list.
- `GET /api/v1/dashboard/status` — Running health of core threads.

### B. Ingestion Interface (`threat_routes.py`)
- `POST /api/v1/threat/events/ingest`
  - **Payload Contract**:
    ```json
    {
      "event": {
        "source": { "ip": "192.168.1.10" },
        "destination": { "ip": "10.0.0.5", "port": 80 },
        "timestamp": "2026-07-27T08:00:00Z",
        "event_type": "web_attack"
      }
    }
    ```
  - **Auth**: Checked via `X-API-Key` header (if enabled).

### C. Attack Forecasting (`prediction_routes.py`)
- `GET /api/v1/predictions/forecast` — General active forecasts.
- `GET /api/v1/predictions/forecast/{source_ip}` — Targeted path analysis for a specific IP.
- `GET /api/v1/predictions/history` — Historical prediction logs list.

### D. Case & Investigation Studio (`investigation_routes.py` and `incident_routes.py`)
- `POST /api/v1/investigations/generate/{source_ip}` — Queue a manual AI report.
- `GET /api/v1/investigations/incidents` — Active incident chains list.
- `GET /api/v1/incidents/{incident_id}` — Get single incident ticket.
- `POST /api/v1/incidents/{incident_id}/assign` — Assign case to analyst.
- `POST /api/v1/incidents/{incident_id}/close` — Update ticket status to closed.
- `GET /api/v1/incidents/{incident_id}/export/json` — Export report details as JSON.
- `GET /api/v1/incidents/{incident_id}/export/pdf` — Generates and downloads PDF report.

### E. Rule Studio & Custom Rules (`rule_routes.py`)
- `GET /api/v1/rules/` — List all loaded rules.
- `POST /api/v1/rules/` — Create a custom detection rule.
- `GET /api/v1/rules/{rule_id}` — Get a rule by ID.
- `DELETE /api/v1/rules/{rule_id}` — Delete a rule.
- `POST /api/v1/rules/test` — Simulate a dry-run event match.

### F. Threat Intel & Connectors (`connector_routes.py`)
- `GET /api/v1/connectors/` — List dynamic connectors state.
- `POST /api/v1/connectors/{connector_name}/enable` — Enable dynamic connector.
- `POST /api/v1/connectors/{connector_name}/disable` — Disable dynamic connector.
- `GET /api/v1/connectors/enrich/{ip}` — Trigger enrichment lookup.

### G. Remediation Actions (`soar_routes.py`)
- `GET /api/v1/soar/audit` — List SOAR action logs.
- `POST /api/v1/soar/execute` — Manually trigger remediation action.

### H. Alarm Suppressions (`suppression_routes.py`)
- `GET /api/v1/suppressions/` — List suppression rules.
- `POST /api/v1/suppressions/` — Add IP, rule, or window whitelist.
- `DELETE /api/v1/suppressions/{suppression_id}` — Delete whitelist rule.

### I. Real-time Streaming WebSockets (`ws_routes.py`)
- `WS /api/v1/ws/live`
  - **Broadcast Protocol**: Pushes continuous JSON messages when events are parsed:
    ```json
    {
      "type": "alert",
      "data": {
        "alert_id": "ALT-123",
        "source_ip": "192.168.1.15",
        "severity": "high",
        "rule_name": "Web SQL Injection Attempt",
        "timestamp": "2026-07-27T08:01:00Z"
      }
    }
    ```

## 3. Environment Variable Binding Reference

These configuration variables bind systems together in `.env` and `settings.py`:

| Variable Name | Default Value | Target Component | Connection / Binding Purpose |
|---|---|---|---|
| `DFNETX_API_KEY` | `change-me-strong-random-key` | Core / Collectors | Validates collector requests to `/threat/events/ingest`. |
| `JWT_SECRET_KEY` | `change-me-32-char...` | API Auth Layer | Used to sign and verify analyst sessions. |
| `DFNETX_AUTH_ENABLED`| `true` | FastAPI | Toggles authentication enforcement on routers. |
| `OPENAI_API_KEY` | None | AI Layer / Reports | Used for incident executive summaries & narratives. |
| `GEMINI_API_KEY` | None | AI Layer / Reports | Fallback/primary LLM provider key. |
| `VIRUSTOTAL_API_KEY` | None | VirusTotal Connector| Key used to verify malicious IP signatures. |
| `WAZUH_URL` | None | Wazuh Connector | Connects Wazuh Manager REST API to Dashboard. |
| `DATA_DIR` | `/data` | SQLite Stores | Root mount directory for SQLite databases. |
| `PORT` | `8000` | Uvicorn Server | Port on which the FastAPI application binds. |

---

# SECTION 4: ENGINEERING AUDIT FINDINGS (ISSUES)

This section maps all architectural, logical, syntax, security, and integration issues discovered during our complete codebase and runtime verification audit.

## 1. Syntax Bugs & Typo Crashes

### Issue 1.1: Typo in `connector_routes.py` Offline Exception
- **File**: `dfnetx_core/api/connector_routes.py` (Line 10)
- **Code**: `raise HTTPException(staatus_code=503, detail="Connector Registry offline")`
- **Impact**: When the `ConnectorRegistry` is failing or offline, calling `/api/v1/connectors/` will crash the thread with a `TypeError: HTTPException.__init__() got an unexpected keyword argument 'staatus_code'` instead of returning a clean 503 error.

## 2. Incomplete Features & Missing abstractions

### Issue 2.1: Missing `rule_tester` Engine Singleton
- **File**: `dfnetx_core/api/rule_routes.py` (Line 63-66)
- **Code**:
  ```python
  tester = getattr(request.app.state.engines, "rule_tester", None)
  if not tester:
      raise HTTPException(status_code=503, detail="Rule Tester offline")
  ```
- **Impact**: The rule testing endpoint `/api/v1/rules/test` is permanently broken. During server startup, `main.py` instantiates the `EnginesState` state but never initializes `engines.rule_tester`. Therefore, any simulation run to test a rule fails with a `503 Service Unavailable: Rule Tester offline` response.

### Issue 2.2: Empty `dashboard.js` Asset
- **File**: `dashboard/js/dashboard.js`
- **Impact**: This file is completely empty. Although the frontend dashboard is functional, all JavaScript (which is over 1,300 lines of setup, chart rendering, API polling, and WebSocket manipulation) is located entirely inline within `dashboard/index.html`. This makes it difficult to maintain and violates clean frontend separation of concerns.

## 3. Disconnected / Broken Pipelines (Runtime Engine Level)

### Issue 3.1: Disconnected Predictions Table Sync
- **File**: `dfnetx_core/prediction_engine/services/prediction_service.py` (Line 153) and `dfnetx_core/api/dashboard_routes.py` (Line 104)
- **Description**:
  - The `PredictionService` processes incoming alerts and writes forecast models to `predictions.db` via `PredictionStore.save()`.
  - However, the dashboard API `/api/v1/dashboard/predictions` (which the UI calls to populate the "Threat Forecast" card) retrieves results by calling `get_predictions()` on the central `EventStore` (`events.db`), querying its internal `prediction` table.
  - No part of the threat or prediction engine ever writes to the `prediction` table in `events.db`. Thus, `/api/v1/dashboard/predictions` is disconnected from the running engine and always returns an empty list, leaving the Threat Forecast card empty in real runtime.

### Issue 3.2: Websocket/EventBus Startup Race Condition
- **File**: `dfnetx_core/response_engine/soar_engine.py` (Line 56) and `main.py` (Line 32)
- **Description**:
  - `SOAREngine` is instantiated at module import time inside `soar_routes.py` via `soar_engine = SOAREngine()`.
  - The constructor of `SOAREngine` instantiates `EventSubscriber` and tries to subscribe to `soar.trigger`.
  - Since uvicorn imports all router modules *before* executing FastAPI's `lifespan` handler (where `init_bus()` is run), the event bus database is not yet initialized when `EventSubscriber` is created.
  - This raises an immediate `RuntimeError` inside `_get_db()` and triggers continuous polling errors: `[Subscriber] Poll error: EventBus not initialized. Call init_bus() first.` during startup.

### Issue 3.3: Dashboard Incident KPI not updated by WS or overview Polling
- **File**: `dashboard/index.html`
- **Description**:
  - The Correlated Incidents KPI card (`id="kpi-incidents"`) displays the number of multi-source attacks.
  - However, the WebSocket update loop does not push updates to this card, and the Overview tab polling loop does not refresh it.
  - The value is only fetched when switching manually to the `'view-incidents'` tab (which calls `fetchCorrelations()`). On the main home dashboard, the count remains static at `0` unless the user navigates tabs.

## 4. Missing Infrastructure / Stack Gaps

### Issue 4.1: Shuffle SOAR is completely absent
- **Description**: The project's listed stack includes "Shuffle SOAR".
- **Impact**:
  - There is no Shuffle service defined in `docker-compose.yml`.
  - There are no APIs or hook integrations connecting Shuffle to the FastAPI backend.
  - Remediation playbooks are handled locally by a lightweight simulated Python queue (`SOAREngine`) which logs to a local `soar_audit.db` SQLite file.

### Issue 4.2: Keycloak is completely absent
- **Description**: The project's listed stack includes "Keycloak".
- **Impact**:
  - No Keycloak container is configured in `docker-compose.yml`.
  - Authentication in FastAPI is instead managed by a custom bearer token and API-key module (`security/auth.py`).

## 5. Security Vulnerabilities & Gaps

### Issue 5.1: Missing Authentication Enforcement on FastAPI Routers
- **Description**:
  - The authentication layer (`require_soc_analyst`, `require_admin`) is imported in all major routers (`rule_routes.py`, `incident_routes.py`, `investigation_routes.py`, `prediction_routes.py`, etc.).
  - However, these dependencies are never actually declared in the route signatures (e.g. `user: dict = Depends(require_admin)`).
  - The only endpoint configuration that actively enforces auth is `suppression_routes.py`.
  - Consequently, critical admin controls (such as manual investigation generation, case status modification, incident details listing, and rules deletion/creation) are exposed publicly to unauthenticated HTTP requests.

---

# SECTION 5: REMEDIATION PLAN (FIX PLAN)

This section provides exact, actionable instructions and code modifications required to resolve all architectural, logical, and security issues identified.

## 1. Fixing Syntax Bugs & Typo Crashes

### Fix 1.1: Resolve `staatus_code` typo in `connector_routes.py`
- **Action**: Correct `staatus_code` to `status_code`.
- **Target File**: `dfnetx_core/api/connector_routes.py` (Line 10)
- **Code Modification**:
```diff
-        raise HTTPException(staatus_code=503, detail="Connector Registry offline")
+        raise HTTPException(status_code=503, detail="Connector Registry offline")
```

## 2. Completing Engines & Abstractions

### Fix 2.1: Initialize `rule_tester` in `main.py` Startup Lifespan
- **Action**: Instantiate the `RuleStudio` testing engine and assign it to the singleton state container on startup.
- **Target File**: `main.py` (Line 42)
- **Code Modification** (inside `lifespan` context manager):
```diff
     # 2. Initialize Core Engines
     engines.threat = DfNetXThreatEngine()
     engines.prediction = PredictionEngine()
     engines.investigation = InvestigationStudioEngine()
+    engines.rule_tester = RuleStudio(settings.rules_dir)
```

## 3. Resolving Disconnected / Broken Pipelines

### Fix 3.1: Connect predictions API to the correct PredictionStore database
- **Action**: Modify `dashboard_routes.py` to query `PredictionStore` (`predictions.db`) instead of the default `EventStore` (`events.db`), so that the "Threat Forecast" card displays real-time forecasts.
- **Target File**: `dfnetx_core/api/dashboard_routes.py` (Line 103)
- **Code Modification**:
```diff
 @router.get("/predictions")
 async def get_predictions(limit: int = Query(50, ge=1, le=200)):
-    store = _event_store()
-    predictions = store.get_predictions(limit=limit)
+    from dfnetx_core.prediction_engine.storage.prediction_store import PredictionStore
+    p_store = PredictionStore()
+    predictions = p_store.get_all()[:limit]  # Or implement a limit query in PredictionStore
```

### Fix 3.2: Resolve the EventBus/SOAREngine Startup Race Condition
- **Action**: Modify `soar_engine.py` and `soar_routes.py` to initialize `SOAREngine` lazily inside a getter function (`get_soar_engine()`) rather than instantiating it at module import time, ensuring `init_bus()` runs first.
- **Target File**: `dfnetx_core/api/soar_routes.py` (Line 9)
- **Code Modification**:
```diff
-soar_engine = SOAREngine()
+from dfnetx_core.response_engine.soar_engine import get_soar_engine
```
- **Target File**: `dfnetx_core/response_engine/soar_engine.py` (Line 284)
- **Code Modification** (implement lazy initializer for `EventSubscriber` or defer `subscribe` call to a post-startup hook):
```python
_soar_instance = None
_soar_lock = threading.Lock()

def get_soar_engine(num_workers: int = 4) -> SOAREngine:
    global _soar_instance
    if _soar_instance is None:
        with _soar_lock:
            if _soar_instance is None:
                _soar_instance = SOAREngine(num_workers=num_workers)
    return _soar_instance
```

### Fix 3.3: Fix dashboard KPI Incidents Count Update
- **Action**: Add `fetchCorrelations()` to the main page initialization sequence and Overview polling function.
- **Target File**: `dashboard/index.html` (inside `<script>` section)
- **Code Modification**:
```javascript
async function init() {
    await fetchMetrics();
    await fetchTopAttackers();
    await fetchForecasts();
    await fetchCorrelations(); // Added to load KPI incidents count on home page
}
```

## 4. Securing Exposed API Endpoints

### Fix 4.1: Enforce Role-Based Access Control Dependencies
- **Action**: Inject FastAPI dependencies (`Depends(require_soc_analyst)` or `Depends(require_admin)`) into routes that modify settings or view sensitive data.
- **Target Files**:
  - `dfnetx_core/api/rule_routes.py`
  - `dfnetx_core/api/incident_routes.py`
  - `dfnetx_core/api/investigation_routes.py`
- **Code Modification** (Example inside `dfnetx_core/api/rule_routes.py` Line 18):
```diff
 @router.post("/")
-async def create_rule(request: Request, payload: RulePayload):
+async def create_rule(request: Request, payload: RulePayload, user: dict = Depends(require_admin)):
```
- **Code Modification** (Example inside `dfnetx_core/api/incident_routes.py` Line 12):
```diff
 @router.get("/{incident_id}")
-async def get_incident(request: Request, incident_id: str):
+async def get_incident(request: Request, incident_id: str, user: dict = Depends(require_soc_analyst)):
```
