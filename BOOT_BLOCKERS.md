# DfNetX V10 — Boot Blockers Registry

This document lists the specific code structures, config parameters, and environment states that act as blocker points during platform boot-up.

---

## 1. Registered Boot Blockers

### Blocker 1: Module-level SOAREngine Instantiation (Import Race Condition)
* **Subsystem**: `event_bus` / `response_engine`
* **Trigger Point**: `dfnetx_core/api/soar_routes.py` Line 9 (`soar_engine = SOAREngine()`)
* **Underlying Blocker**: `SOAREngine.__init__()` attempts to create an `EventSubscriber` which queries `event_bus/events.db` before `init_bus()` is run by FastAPI's `lifespan` hook.
* **Impact**: Raises a `RuntimeError` or `sqlite3.OperationalError` during Python import module parsing. Uvicorn aborts the boot sequence.
* **Code Evidence**: `C:\Users\15arg\mini-soc-defense-platform\dfnetx_core\response_engine\soar_engine.py` Line 56 (`self.subscriber = EventSubscriber()`) and `main.py` Line 27 (`from dfnetx_core.api.soar_routes import router as soar_router`).
* **Status**: **Verified by Code & Runtime** (verified by startup logs).

### Blocker 2: Syntax Typo in `connector_routes.py`
* **Subsystem**: `connector_framework`
* **Trigger Point**: `dfnetx_core/api/connector_routes.py` Line 10
* **Underlying Blocker**: Syntax error: `staatus_code=503`.
* **Impact**: If the connector registry fails or is uninitialized, calling this router causes a `TypeError` crash in Python's FastAPI runtime, translating a standard exception handling routine into a server-crashing bug.
* **Code Evidence**: `C:\Users\15arg\mini-soc-defense-platform\dfnetx_core\api\connector_routes.py` Line 10.
* **Status**: **Verified by Code & Runtime**.

### Blocker 3: Database Directory Access Permissions
* **Subsystem**: `storage`
* **Trigger Point**: `dfnetx_core/storage/event_store.py` Line 23 (`self.db_path = settings.events_db`)
* **Underlying Blocker**: The database directory must have full read/write permissions for the FastAPI process user. If the directory is read-only or root-owned, SQLite fails to create/access `events.db`.
* **Impact**: Writable connections cannot be opened, aborting startup lifespan executions.
* **Code Evidence**: `C:\Users\15arg\mini-soc-defense-platform\dfnetx_core\storage\event_store.py` Line 19.
* **Status**: **Verified by Code**.

### Blocker 4: Mandatory settings.DFNETX_API_KEY / JWT_SECRET_KEY Configuration
* **Subsystem**: `security`
* **Trigger Point**: `dfnetx_core/security/auth.py`
* **Underlying Blocker**: If `AUTH_ENABLED=true` in settings, both `DFNETX_API_KEY` and `JWT_SECRET_KEY` must satisfy minimum length and structure requirements. If they are default placeholder strings, the authentication layer is vulnerable, or fails to decode JWT tokens.
* **Impact**: Prevents secure sessions from resolving correctly.
* **Code Evidence**: `C:\Users\15arg\mini-soc-defense-platform\dfnetx_core\security\auth.py` Line 29-55.
* **Status**: **Verified by Code**.
