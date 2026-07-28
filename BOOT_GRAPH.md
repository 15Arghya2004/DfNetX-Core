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

## 2. Active Daemon Threads Registry

The table below catalogs every thread spawned by the DfNetX FastAPI server process:

| Thread Name / ID | Spawn Source Class | Target Function / Loop | Daemon? | Blocker Severity | Verification Evidence |
|---|---|---|---|---|---|
| **Main Thread** | Uvicorn | Event Loop (`asyncio`) | NO | **CRITICAL** | `python main.py` execution |
| **`dfnetx-ml-learning-worker`**| `OnlineLearningWorker` | `self.trainer.train_step()` | YES | **OPTIONAL** | Named explicitly in `online_learning.py` Line 24 |
| **`correlation-cleanup`** | `CorrelationEngine` | `self._cleanup_loop()` | YES | **RUNTIME BLOCKER** | Named explicitly in `correlation_engine.py` Line 108 |
| **SOAR Worker Threads** (x4) | `SOAREngine` | `self._worker_loop()` | YES | **RUNTIME BLOCKER** | Initiated in loop in `soar_engine.py` Line 47 |
| **SOAR Subscriber Thread** | `SOAREngine` / `EventSubscriber` | `poll_loop()` | YES | **BOOT BLOCKER** | Triggered in `soar_engine.py` Line 58 |
| **Raw Events Subscriber Thread** | `subscribers.py` / `EventSubscriber` | `poll_loop()` | YES | **RUNTIME BLOCKER** | Triggered in `subscribers.py` Line 18 |
| **Alerts Subscriber Thread** | `subscribers.py` / `EventSubscriber` | `poll_loop()` | YES | **RUNTIME BLOCKER** | Triggered in `subscribers.py` Line 25 |
| **Incidents Subscriber Thread** | `subscribers.py` / `EventSubscriber` | `poll_loop()` | YES | **RUNTIME BLOCKER** | Triggered in `subscribers.py` Line 32 |
| **Investigation Job Worker** | `InvestigationWorker` | `self._worker_loop()` | YES | **RUNTIME BLOCKER** | Started in `worker.py` Line 17 |
| **Rule Hot-Reload Observer** | `RuleReloader` / `Observer` | Watchdog File Events | YES | **RUNTIME BLOCKER** | Started in `hot_reload.py` Line 50 |

---

## 3. Queue Buffers Registry

The table below catalogs every in-memory queue backing the engines:

| Queue Object Reference | Subsystem | Element Datatype | Maximum Bounds | Blockers |
|---|---|---|---|---|
| `_learning_queue` | `OnlineLearningWorker` | Dictionary (`x_vec` + labels) | 5,000 items | None (drops if full or limits size) |
| `self.playbook_queue` | `SOAREngine` | Dictionary (playbook, context) | Unbounded | Downstream worker execution bottleneck |
| `self.job_queue` | `InvestigationStudioEngine` | Dictionary (source_ip, incident_id) | Unbounded | Thread join bottleneck on stop |
| `events` table (SQLite) | `EventBus` | JSON (topic, payload) | Database limit | Contention/Lock on SQLite write transactions |

---

## 4. Shutdown Order & Cleanup Actions

When FastAPI receives a termination signal (`SIGINT` or `SIGTERM`), the lifespan context executes the cleanup sequence:

```
[Lifespan Context Shutdown]
   │
   ├── 1. Stops RuleReloader
   │      └── Calls observer.stop() & observer.join()
   │
   ├── 2. Stops EventBus Subscribers
   │      └── Calls stop_subscribers() (sets running=False on all subscriber loops)
   │
   ├── 3. Stops ML Online Learning Worker
   │      └── Calls stop_learning_worker() (sets running=False)
   │
   ├── 4. Stops Investigation Job Worker
   │      └── Calls engines.investigation.stop() (enqueues None and joins worker thread)
   │
   └── 5. Closes Uvicorn process
```
