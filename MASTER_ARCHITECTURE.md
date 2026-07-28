# DfNetX V10 — Master Architecture Document

This document serves as the definitive reference for the internal architecture, design patterns, component relationships, thread models, and database flows of the DfNetX platform. Every mapping is validated against codebase files or live execution results.

---

## SECTION 1: SYSTEM OVERVIEW & PHYSICAL REPOSITORY MAP

DfNetX is a modular Python-based FastAPI application backed by background service threads and SQLite databases. Below is the mapping of all system folders, modules, and configurations:

### Physical Directory Map

```
mini-soc-defense-platform/
├── main.py                            ← Process Entry Point (Uvicorn host)
├── docker-compose.yml                 ← Container Orchestration (8 Services)
├── .env                               ← Local Configuration variables
├── dashboard/                         ← Nginx Web Frontend Layout
│   ├── index.html                     ← Dashboard UI, WebSockets & inline JS scripts
│   └── nginx.conf                     ← Reverse Proxy reverse routes config
├── suricata/                          ← Intrusion Detection rules & sniffer config
│   ├── suricata.yaml                  ← Sniffer interface mapping configuration
│   └── rules/                         ← Threat Signatures directory (10 Files)
└── dfnetx_core/                      ← Backend Core Package
    ├── ai_layer/                      ← LLM Providers (OpenAI, Gemini, Dummy)
    ├── api/                           ← FastAPI Endpoint Routers (11 Routes)
    ├── collectors/                    ← Log tail agents (Suricata & Wazuh tailers)
    ├── config/                        ← Settings parser & secrets manager
    ├── connector_framework/           ← Dynamic threat intelligence registry
    ├── enrichment/                    ← MITRE mappings & threat intel lookups
    ├── event_bus/                     ← SQLite Pub/Sub message broker
    ├── investigation_engine/          ← PDF Automated Report builder & scheduler
    ├── metrics/                       ← Live latency & metrics tracker
    ├── ml_engine/                     ← Threat classifier & Risk scorer
    ├── normalization/                 ← Log normalizers & Canonical schema
    ├── prediction_engine/             ← Markov chain forecast engines
    ├── response_engine/               ← SOAR Active Response playbook runners
    ├── rule_define_studio/            ← Custom JSON rules compiler & hot reloader
    ├── storage/                       ← EventStore SQLite database manager
    └── suppression/                   ← IP, rule, & window whitelist engine
```

---

## SECTION 2: package & MODULE DEPENDENCY GRAPH

```mermaid
graph TD
    %% Baseline Imports
    Config[dfnetx_core/config/settings] -->|Loads| Env[.env file]
    Storage[dfnetx_core/storage/event_store] -->|Imports settings| Config
    EventBus[dfnetx_core/event_bus/bus] -->|Imports settings| Config
    
    %% Engine Modules
    Normalizer[dfnetx_core/normalization/normalizer] -->|Translates schemas| Schema[dfnetx_core/normalization/schema]
    Threat[dfnetx_core/threat_engine/engine] -->|Normalizes| Normalizer
    Threat -->|Scores Risk| ML[dfnetx_core/ml_engine/engine]
    Threat -->|Evaluates conditions| Rules[dfnetx_core/rule_define_studio/studio]
    Threat -->|Persists alerts| Storage
    
    Predict[dfnetx_core/prediction_engine/engine] -->|Computes paths| Markov[dfnetx_core/prediction_engine/models/markov_chain]
    Predict -->|Persists forecasts| PredStore[dfnetx_core/prediction_engine/storage/prediction_store]
    
    Correlation[dfnetx_core/threat_engine/correlation/correlation_engine] -->|Queries history| Storage
    Correlation -->|Promotes incidents| EventBus
    
    SOAR[dfnetx_core/response_engine/soar_engine] -->|Subscribes to soar.trigger| EventBus
    SOAR -->|Logs active playbooks| SQLiteSoar[(soar_audit.db)]
    
    Investigation[dfnetx_core/investigation_engine/engine] -->|Schedules jobs| JobQueue[dfnetx_core/investigation_engine/queue]
    JobQueue -->|Prompts| AI[dfnetx_core/ai_layer/provider]
    JobQueue -->|Writes reports| Storage
```

---

## SECTION 3: CLASS HIERARCHY & OBJECT OWNERSHIP

```mermaid
classDiagram
    %% Core Classes
    class BaseSOARProvider {
        <<abstract>>
        +trigger_playbook()
        +execute_action()
    }
    class SOAREngine {
        +subscriber: EventSubscriber
        +playbook_queue: Queue
        +workers: List[Thread]
        +trigger_playbook()
        +execute_action()
    }
    BaseSOARProvider <|-- SOAREngine

    class BaseConnector {
        <<abstract>>
        +enrich()
        +ingest()
    }
    class VirusTotalConnector {
        +name: str
        +enrich()
    }
    class AbuseIPDBConnector {
        +name: str
        +enrich()
    }
    BaseConnector <|-- VirusTotalConnector
    BaseConnector <|-- AbuseIPDBConnector

    class AIProvider {
        <<abstract>>
        +generate_text()
    }
    class OpenAIProvider {
        +client: OpenAI
        +generate_text()
    }
    class GeminiProvider {
        +model: GenerativeModel
        +generate_text()
    }
    class DummyProvider {
        +generate_text()
    }
    AIProvider <|-- OpenAIProvider
    AIProvider <|-- GeminiProvider
    AIProvider <|-- DummyProvider
```

### Object Ownership Layout

- **FastAPI Application State**: Owns `app.state.engines` which is an instance of `EnginesState`.
- **`EnginesState`**: Owns `threat` (`DfNetXThreatEngine`), `prediction` (`PredictionEngine`), `investigation` (`InvestigationStudioEngine`), and `rule_tester` (currently uninitialized in `main.py`).
- **`DfNetXThreatEngine`**: Owns `normalizer` (`EventNormalizer`), `registry` (`RuleRegistry`), `ml_engine` (`MLEngine`), and `mitre_mapper` (`MitreMapper`).
- **`PredictionEngine`**: Owns `service` (`PredictionService`), which owns `graph` (`AttackGraph`), `markov` (`MarkovChain`), and `store` (`PredictionStore`).
- **`InvestigationStudioEngine`**: Owns `scheduler` (`ReportScheduler`), `store` (`ReportStore`), `cases` (`CaseManager`), and `worker` (`InvestigationWorker`).

---

## SECTION 4: THREAD & QUEUE ARCHITECTURE

The DfNetX process utilizes multiple background threads and queues within the Python runtime.

```mermaid
graph TD
    %% Main process
    Uvicorn[Uvicorn Main Thread] -->|Spawns| Ob[watchdog observer thread]
    Uvicorn -->|Spawns| Cleanup[correlation-cleanup thread]
    Uvicorn -->|Spawns| ML_Learn[dfnetx-ml-learning-worker thread]
    Uvicorn -->|Spawns| Inv[Investigation Job worker thread]
    
    %% SOAR Workers
    Uvicorn -->|Spawns SOAREngine| SOAR_Sub[SOAR Subscriber Thread]
    Uvicorn -->|Spawns workers| SOAR_W1[SOAR Worker 1]
    Uvicorn -->|Spawns workers| SOAR_W2[SOAR Worker 2]
    
    %% Subscribers
    Uvicorn -->|init_subscribers| Sub_Raw[Sub Raw Thread]
    Uvicorn -->|init_subscribers| Sub_Alert[Sub Alert Thread]
    Uvicorn -->|init_subscribers| Sub_Inc[Sub Incident Thread]
    
    %% Queues
    Sub_Raw -->|Pub/Sub Table| SQLiteQueue[(SQLite Event Bus)]
    Sub_Alert -->|Playbook Queue| QueueSOAR[SOAR Queue]
    Sub_Inc -->|Job Queue| QueueInv[Investigation Queue]
    ML_Learn -->|Learning Queue| QueueML[ML Queue]
```

### Queue Definitions

1. **SQLite Event Bus Queue**: Table `events` in `event_bus/events.db` handles raw logs and alerts routing. Managed via `sqlite3` writes and reads.
2. **SOAR Playbook Queue**: Python `queue.Queue` inside `SOAREngine` processes asynchronous playbook commands.
3. **Investigation Queue**: Python `queue.Queue` inside `InvestigationStudioEngine` coordinates manual and automatic AI report generation.
4. **MLEngine feedback queue**: `_learning_queue` (`queue.Queue` max size 5,000) inside `online_learning.py` feeds labeled samples to the training loop.

---

## SECTION 5: SQLITE DATABASE ARCHITECTURE

DfNetX is backed by 6 separate SQLite databases located within the data directory (`DATA_DIR`):

```mermaid
graph LR
    events.db[(events.db)] -->|Tables| T_Raw[raw_events]
    events.db -->|Tables| T_Alert[alerts]
    events.db -->|Tables| T_Inc[incidents]
    events.db -->|Tables| T_Chains[correlation_chains]
    
    predictions.db[(predictions.db)] -->|Tables| T_Pred[predictions]
    
    investigations.db[(investigations.db)] -->|Tables| T_Rep[reports]
    investigations.db -->|Tables| T_Cases[cases]
    
    soar_audit.db[(soar_audit.db)] -->|Tables| T_Actions[soar_actions]
    
    registry.db[(registry.db)] -->|Tables| T_Models[model_registry]
    
    event_bus.db[(events.db inside event_bus)] -->|Tables| T_Bus[events]
```

---

## SECTION 6: DOCKER CONTAINER & NETWORK GRAPH

The local environment consists of two isolated Docker bridge networks:

```mermaid
graph TD
    subgraph dvwa-net
        dvwa[dfnetx-dvwa container] <--> dvwa-db[dfnetx-dvwa-db container]
    end

    subgraph dfnetx-net
        core[dfnetx-core container]
        nginx[dfnetx-dashboard container]
        wazuh[dfnetx-wazuh container]
        suricata-col[dfnetx-suricata-collector container]
        wazuh-col[dfnetx-wazuh-collector container]
    end

    %% Capture linkage
    suricata[dfnetx-suricata container] -->|Sniffs eth0| dvwa
    suricata -->|Writes logs| suricata-col
    
    %% Communication linkages
    wazuh -->|Writes logs| wazuh-col
    suricata-col -->|POST /threat/events/ingest| core
    wazuh-col -->|POST /threat/events/ingest| core
    nginx <-->|Reverse Proxy API/WS| core
```

- **Bridge Network `dvwa-net`**: Subnet `172.21.0.0/16`.
- **Bridge Network `dfnetx-net`**: Subnet `172.20.0.0/16`.

---

## SECTION 7: API ROUTING & WEBSOCKET GRAPH

FastAPI routing binds endpoints directly to database queries and background job triggers:

```mermaid
graph TD
    Gateway[Nginx proxy: 80] -->|Proxy API| API[dfnetx-core: 8000]
    
    %% API router mappings
    API -->|/api/v1/dashboard/metrics| R_Dash[dashboard_routes.py]
    API -->|/api/v1/threat/events/ingest| R_Threat[threat_routes.py]
    API -->|/api/v1/predictions/forecast| R_Pred[prediction_routes.py]
    API -->|/api/v1/investigations/generate| R_Inv[investigation_routes.py]
    API -->|/api/v1/rules| R_Rules[rule_routes.py]
    API -->|/api/v1/connectors| R_Conn[connector_routes.py]
    API -->|/api/v1/soar| R_SOAR[soar_routes.py]
    API -->|/api/v1/suppressions| R_Supp[suppression_routes.py]
    API -->|/api/v1/ws/live| WS_Live[ws_routes.py]
    
    %% WebSockets
    WS_Live -->|WebSocket broadcast| Browser[Analyst Browser]
```

---

## SECTION 8: STARTUP & SHUTDOWN CHRONOLOGY

### Startup Lifecycle Flow (Verified by main.py)

```
1. Module Import Phase
   ├── Uvicorn loads main.py
   ├── Routers are imported
   └── SOAREngine is prematurely instantiated (Triggers SQLite warning since init_bus is not run yet)

2. Lifespan Startup Hook Execution
   ├── init_bus(settings.event_bus_db) runs (Creates SQLite bus database)
   ├── EnginesState is instantiated
   ├── DfNetXThreatEngine is instantiated (Loads rules pack & starts ml learning worker thread)
   ├── PredictionEngine is instantiated (Loads prediction predictors)
   ├── InvestigationStudioEngine is instantiated (Starts InvestigationWorker job thread)
   ├── RuleReloader observer is started (Spawns watchdog Observer OS monitoring thread)
   └── init_subscribers(engines) runs (Spawns three SQLite bus polling threads)

3. Socket Bind Phase
   └── FastAPI starts listening on 0.0.0.0:8000
```

### Shutdown Lifecycle Flow (Verified by main.py)

```
1. SIGINT / SIGTERM Signal received
2. observer.stop() & observer.join() are called (Stops rule hot reloader observer thread)
3. stop_subscribers() is called (Flags raw, alert, and incident subscription polling loops to terminate)
4. stop_learning_worker() is called (Flags online ML learning thread to terminate)
5. engines.investigation.stop() is called (Stops report generation queue worker)
6. Uvicorn closes HTTP server listener socket
```

---

## SECTION 9: RELATIONSHIP EVIDENCE DIRECTORY

Below is the verification trace for core engine relationships:

### Relationship 1: Threat Engine normalization dependency
- **Source**: `dfnetx_core/threat_engine/engine.py` (Class `DfNetXThreatEngine`)
- **Destination**: `dfnetx_core/normalization/normalizer.py` (Class `EventNormalizer`)
- **File & Function**: `engine.py` Line 81 (inside `__init__`)
- **Verification Evidence**: Imports and initializes `self.normalizer = EventNormalizer()`.
- **Status**: **Verified by Code & Runtime** (verified by unit test `test_e2e_pipeline.py`).

### Relationship 2: EventStore alert persistence dependency
- **Source**: `dfnetx_core/event_bus/subscribers.py` (Function `handle_alert`)
- **Destination**: `dfnetx_core/storage/event_store.py` (Class `EventStore`)
- **File & Function**: `subscribers.py` Line 25 (inside `handle_alert`)
- **Verification Evidence**: Calls `get_event_store().store_alert(alert, source_type)`.
- **Status**: **Verified by Code & Runtime** (verified by unit test `test_e2e_pipeline.py`).

### Relationship 3: Correlation Engine event bus dependency
- **Source**: `dfnetx_core/threat_engine/correlation/correlation_engine.py` (Class `CorrelationEngine`)
- **Destination**: `dfnetx_core/event_bus/bus.py` (Class `EventPublisher`)
- **File & Function**: `correlation_engine.py` Line 239 (inside `_emit_incident`)
- **Verification Evidence**: Calls `EventPublisher().publish("incidents.correlated", {"incident": incident})`.
- **Status**: **Verified by Code & Runtime** (verified by integration tests).

### Relationship 4: Predictions Router Incorrect Data Store Mapping
- **Source**: `dfnetx_core/api/dashboard_routes.py` (Function `get_predictions`)
- **Destination**: `dfnetx_core/storage/event_store.py` (Class `EventStore`)
- **File & Function**: `dashboard_routes.py` Line 103-104
- **Verification Evidence**: Calls `store.get_predictions()` on `events.db` instead of querying `predictions.db`.
- **Status**: **Verified by Code & Runtime** (returns empty array at runtime despite predictions written in `predictions.db`).
