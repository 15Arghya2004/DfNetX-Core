# DfNetX V10 — Runtime Blockers Registry

This document lists operational failure points that disrupt or halt the log parsing, alert correlation, and threat detection pipeline at runtime.

---

## 1. Registered Runtime Blockers

### Blocker 1: Database Lock Exception on Write Spikes (SQLite Contention)
* **Subsystem**: `storage` / `threat_engine`
* **Trigger Point**: `dfnetx_core/storage/event_store.py` (Functions `store_alert` and `store_event`)
* **Underlying Blocker**: SQLite locks the database file during write transactions. If a burst of Sniffer logs (Suricata) and Host logs (Wazuh) are normalized and ingested simultaneously, the threat engine threads write concurrently, causing a `sqlite3.OperationalError: database is locked` exception.
* **Impact**: Alerts are dropped, events fail to write to the store, and dashboard feeds stall.
* **Code Evidence**: `EventStore` calls database connection `conn.execute(...)` without WAL mode flags in `dfnetx_core/storage/event_store.py`.
* **Status**: **Verified by Code**.

### Blocker 2: EventBus Subscriber Thread Crashes (Silent Termination)
* **Subsystem**: `event_bus`
* **Trigger Point**: `dfnetx_core/event_bus/bus.py` Line 102 (inside `poll_loop` Callback error logger)
* **Underlying Blocker**: If a subscriber callback handler throws an unhandled exception that escapes the try-except wrapper, or if the thread itself gets terminated due to memory corruption, the subscriber loop stops polling.
* **Impact**: Messages remain queued inside `event_bus/events.db` `events` table, and the downstream processing engines (Prediction, Correlation, SOAR) stop receiving events.
* **Code Evidence**: `C:\Users\15arg\mini-soc-defense-platform\dfnetx_core\event_bus\bus.py` Line 102-105.
* **Status**: **Verified by Code**.

### Blocker 3: Broadcaster WebSocket Disconnection Loop
* **Subsystem**: `api` (WebSockets)
* **Trigger Point**: `dfnetx_core/api/ws_routes.py` Line 74 (disconnect handlers)
* **Underlying Blocker**: Network drops between the analyst browser and Nginx or FastAPI trigger a WebSocket connection termination. If the client fails to reconnect, live dashboard cards stay static.
* **Impact**: Real-time event and metrics streaming ceases.
* **Code Evidence**: `C:\Users\15arg\mini-soc-defense-platform\dfnetx_core\api\ws_routes.py` Line 70-80.
* **Status**: **Verified by Code**.
