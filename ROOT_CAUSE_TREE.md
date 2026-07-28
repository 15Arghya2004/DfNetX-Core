# DfNetX V10 — Root Cause Failure Analysis

This document catalogs the primary root causes behind system-level errors and describes how they propagate downstream across the DfNetX platform.

---

## 1. Root Cause Failure Directory

### Root Cause 1: Pre-Lifespan Module-Level Instantiations
* **What fails**: FastAPI boot process.
* **Why**: The python modules are parsed before the FastAPI `lifespan` handler runs. Instantiating classes that reference runtime resources (e.g. SQLite database connections) inside module global variables causes immediate errors because the initialization code (`init_bus()`) has not run yet.
* **Where**: `dfnetx_core/api/soar_routes.py` (Line 9) and `dfnetx_core/response_engine/soar_engine.py` (Line 56).
* **How**: Python attempts to resolve `soar_engine = SOAREngine()`, which creates an `EventSubscriber()`, which calls `_get_db()`, throwing a `RuntimeError("EventBus not initialized")` or raising a `ConnectionRefusedError`/`sqlite3.OperationalError` because the databases have not been set up.
* **Impact**: Blocks the FastAPI ASGI process from booting, throwing a startup trace.
* **Recovery**: Process restart after code change (lazy evaluation).
* **Evidence**: Startup logs in `C:/Users/15arg/.gemini/antigravity-ide/brain/21db5782-460b-44b8-a9e5-b942daa92c9e/.system_generated/tasks/task-133.log` showing `EventBus not initialized` warnings.

### Root Cause 2: Syntax typos in HTTP Exception returns
* **What fails**: Route response calls.
* **Why**: Developer mistyped parameter `status_code` as `staatus_code`.
* **Where**: `dfnetx_core/api/connector_routes.py` (Line 10).
* **How**: When registry lookup fails, `HTTPException(staatus_code=503)` is invoked.
* **Impact**: Crashes the handler thread with a Python `TypeError` instead of returning a clean HTTP error to the client, converting a standard service offline warning into an unhandled server crash (HTTP 500).
* **Recovery**: Code update.
* **Evidence**: Code snippet at `dfnetx_core/api/connector_routes.py#L10`.

### Root Cause 3: Database mismatch/decoupling
* **What fails**: Forecast metrics widget.
* **Why**: The backend engine writes predictions to `predictions.db`, while the dashboard API endpoint reads predictions from the `prediction` table in the central `events.db`.
* **Where**: `dfnetx_core/api/dashboard_routes.py` (Line 103).
* **How**: The API executes `SELECT * FROM prediction`, which returns zero rows since the table is never updated by the prediction engine.
* **Impact**: The UI remains permanently empty/static.
* **Recovery**: Rerouting queries.
* **Evidence**: Tested API `/api/v1/dashboard/predictions` returning an empty array while the file `predictions.db` has written rows.

### Root Cause 4: Multi-threaded SQLite Write Contention
* **What fails**: Alert persistence and event queue writes.
* **Why**: SQLite is a serverless file-based database. When multiple background threads (Threat, Prediction, Correlation, SOAR) attempt to write to the same database simultaneously, a `sqlite3.OperationalError: database is locked` can occur.
* **Where**: `dfnetx_core/storage/event_store.py` (during high-throughput sniffer bursts).
* **How**: A subscriber thread attempts to run an `INSERT` statement while another thread is executing a transaction.
* **Impact**: Raw logs are dropped, alerts fail to persist, and backpressure spikes.
* **Recovery**: SQLite transaction retry loops (e.g. increasing connection timeout to 10s or utilizing WAL mode).
* **Evidence**: SQLite timeouts configured in `soar_engine.py` Line 64 (`timeout=10`).
* **Status**: **Verified by Code**.
