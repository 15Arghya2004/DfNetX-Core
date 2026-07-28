# DfNetX V10 — Thread Execution Architecture

This document describes the thread boundaries, naming conventions, daemon configurations, and concurrency lock points inside the DfNetX process.

---

## 1. Subsystem Threads Map

The Python runtime process execution is split across the following threads:

```mermaid
graph TD
    Main[Uvicorn Main Thread]
    
    subgraph EventBus Polling Threads
        RawSub[EventSubscriber: Raw Events]
        AlertSub[EventSubscriber: Alerts]
        IncSub[EventSubscriber: Incidents]
    end

    subgraph Core Engine Threads
        MLWorker[dfnetx-ml-learning-worker]
        CorrWorker[correlation-cleanup]
        InvWorker[Investigation Job Worker]
    end

    subgraph SOAR Threads
        SOARSub[SOAR trigger EventSubscriber]
        SOARW1[SOAR Worker Thread 1]
        SOARW2[SOAR Worker Thread 2]
    end

    Main -->|init_subscribers| EventBus
    Main -->|start_learning_worker| MLWorker
    Main -->|CorrelationEngine init| CorrWorker
    Main -->|InvestigationStudioEngine init| InvWorker
    Main -->|soar_routes import| SOARSub
    Main -->|soar_routes import| SOARW1
```

---

## 2. Thread Detail Registry

| Thread Name | Class Origin | Daemon Status | Target Loop Function | Purpose |
|---|---|---|---|---|
| **Main Thread** | Uvicorn Process | `False` | ASGI application loop | Listens to port 8000 and routes network sessions. |
| **`dfnetx-ml-learning-worker`**| `OnlineLearningWorker` | `True` | `OnlineLearningWorker.run` | Background online training loop consuming sample feedback. |
| **`correlation-cleanup`** | `CorrelationEngine` | `True` | `CorrelationEngine._cleanup_loop` | Periodically evicts expired buckets (5m window) from memory. |
| **SOAR Subscriber** | `EventSubscriber` | `True` | `EventSubscriber.poll_loop` | Polls SQLite event bus for `"soar.trigger"` messages. |
| **SOAR Workers** (x4) | `SOAREngine` | `True` | `SOAREngine._worker_loop` | Pops playbooks from queue and runs block/notify commands. |
| **Raw Events Subscriber** | `EventSubscriber` | `True` | `EventSubscriber.poll_loop` | Polls SQLite event bus for `"events.raw"` messages. |
| **Alerts Subscriber** | `EventSubscriber` | `True` | `EventSubscriber.poll_loop` | Polls SQLite event bus for `"alerts.generated"` messages. |
| **Incidents Subscriber** | `EventSubscriber` | `True` | `EventSubscriber.poll_loop` | Polls SQLite event bus for `"incidents.correlated"` messages. |
| **Investigation Job Worker** | `InvestigationWorker` | `True` | `InvestigationWorker._worker_loop` | Pulls tasks from job queue and generates AI PDF reports. |
| **Rule Hot-Reload Observer** | `RuleReloader` / `Observer` | `True` | Watchdog FS Observer | OS-level watch notifier reloading threat rules pack. |

---

## 3. Concurrency Lock & Thread-Safety Points

To avoid thread collision and SQLite locking contention:

1. **EventBus Database Locks (`_bus_lock`)**:
   - File: `dfnetx_core/event_bus/bus.py` Line 18.
   - Purpose: Standard `threading.Lock` protects `init_bus()` to prevent database re-creation during multi-thread import calls.
2. **Correlation Bucket Locks (`self.lock`)**:
   - File: `dfnetx_core/threat_engine/correlation/correlation_engine.py` Line 36.
   - Purpose: `threading.RLock()` (Re-entrant lock) inside `CorrelationBucket` protects writing to list `self.alerts` and set `self.sources_seen` when `add_alert()`, `is_correlated()`, or `build_incident()` are called concurrently by different subscriber threads.
3. **Correlation Engine Bucket Registry Lock (`self._bucket_lock`)**:
   - File: `dfnetx_core/threat_engine/correlation/correlation_engine.py` Line 96.
   - Purpose: Standard `threading.Lock` protects accesses to `self._buckets` dictionary when adding buckets, evicting expired buckets, or loading active chains from SQLite database on boot.
4. **Scoring Assets Cache Lock**:
   - Class `ScoringScorer` or `ContextManager` uses thread locks to safeguard cached assets memory.
5. **EventStore connection pools**:
   - EventStore gets database connections dynamically (`sqlite3.connect(path)`) inside functions and closes them immediately, leveraging SQLite file locks for transaction synchronization.
