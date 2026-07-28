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

### Step 4: EventBus Message Queue Setup
* **File**: `dfnetx_core/event_bus/bus.py`
* **Class**: None
* **Function**: `init_bus(db_path)`
* **Input**: `settings.event_bus_db` path string.
* **Output**: Initialized `events` table in SQLite.
* **Thread**: Uvicorn Main Thread
* **Database**: `event_bus/events.db`
* **Queue**: None (creates database)
* **Dependencies**: `sqlite3`
* **Exceptions**: `sqlite3.OperationalError`

### Step 5: Threat Engine Setup
* **File**: `dfnetx_core/threat_engine/engine.py`
* **Class**: `DfNetXThreatEngine`
* **Function**: `__init__()`
* **Input**: In-memory singletons reference.
* **Output**: Initialized threat scanner.
* **Thread**: Uvicorn Main Thread
* **Database**: `events.db` (reads rules/profiles)
* **Queue**: None
* **Dependencies**: `EventNormalizer`, `RuleStudio`, `MLEngine`
* **Exceptions**: `FileNotFoundError` (if rules folder is missing).

### Step 6: Prediction Engine Setup
* **File**: `dfnetx_core/prediction_engine/engine.py`
* **Class**: `PredictionEngine`
* **Function**: `__init__()`
* **Input**: None
* **Output**: Initialized forecast service.
* **Thread**: Uvicorn Main Thread
* **Database**: `predictions.db`
* **Queue**: None
* **Dependencies**: `PredictionService`
* **Exceptions**: None

### Step 7: Investigation Studio Setup
* **File**: `dfnetx_core/investigation_engine/engine.py`
* **Class**: `InvestigationStudioEngine`
* **Function**: `__init__()`
* **Input**: None
* **Output**: Running report worker threads.
* **Thread**: Uvicorn Main Thread (spawns `InvestigationWorker` thread)
* **Database**: `investigations.db`
* **Queue**: `self.job_queue`
* **Dependencies**: `ReportScheduler`, `ReportStore`, `CaseManager`
* **Exceptions**: None

### Step 8: EventBus Subscriptions Wires
* **File**: `dfnetx_core/event_bus/subscribers.py`
* **Class**: None
* **Function**: `init_subscribers(engines)`
* **Input**: `EnginesState` instance object.
* **Output**: Running background subscription loop threads.
* **Thread**: Uvicorn Main Thread (spawns 3 polling daemon threads)
* **Database**: `event_bus/events.db`
* **Queue**: `events` table
* **Dependencies**: `EventSubscriber`
* **Exceptions**: None
