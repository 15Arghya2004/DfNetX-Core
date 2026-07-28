# DfNetX V10 — Cascading Dependency Failure Matrix

This document registers the cascading effects of subsystem failures across the platform, mapping how upstream blocker points result in downstream operational drops.

---

## 1. Cascading Dependency Failure Paths

```
 [SQLite Database / Disk Failure]
                │
                ▼ (Cascades to)
     [EventStore Init Fails]
                │
                ▼ (Cascades to)
      [API DB Queries Crash]
                │
                ▼ (Cascades to)
  [Dashboard Metrics endpoints return 500]
                │
                ▼ (Cascades to)
   [Nginx dashboard displays 502 / Offline]
```

---

## 2. Dependency Cascade Registry

### Cascade Path 1: EventBus Blocker to Detection Pipelines
* **Upstream Blocker Point**: `EventBus` (`event_bus/events.db`) disk read/write failure.
* **First Failure**: `EventPublisher.publish()` returns `False` or raises database write exception.
* **Cascading Downstream Effects**:
  1. `threat_routes.py` receives event but publisher fails to queue it to `"events.raw"`.
  2. `DfNetXThreatEngine` subscriber thread receives `0` events. Rule engine sits idle.
  3. No threat alerts are generated.
  4. Correlation Engine and Prediction Engine receive `0` alerts.
  5. Incident queue is empty. Investigation Studio reports are never triggered.
  6. SOAR active playbooks never execute.
* **Verification Evidence**: `C:\Users\15arg\mini-soc-defense-platform\dfnetx_core\event_bus\bus.py` Line 53-65 (publisher exception handling).
* **Status**: **Verified by Code**.

### Cascade Path 2: EventStore Crash to Dashboard API & UI
* **Upstream Blocker Point**: `EventStore` (`events.db`) SQLite file corruption or access lock.
* **First Failure**: `get_event_store()._connect()` throws `sqlite3.OperationalError` or writes fail.
* **Cascading Downstream Effects**:
  1. `dashboard_routes.py` endpoint functions (e.g. `get_metrics()`) catch exception and log `[EventStore] failed` warnings.
  2. API endpoints return empty results (`[]` or `{"total_events": 0}`) or crash with HTTP 500 error.
  3. Nginx passes through HTTP 500 error or is disconnected.
  4. Analyst browser Dashboard UI displays `0` counts on all cards, or reports connectivity timeouts.
* **Verification Evidence**: `dfnetx_core/storage/event_store.py` (all query wrappers catch exceptions and return empty defaults `[]` or `0`).
* **Status**: **Verified by Code**.

### Cascade Path 3: AI Layer Timeout to Investigation Report Generation
* **Upstream Blocker Point**: OpenAI or Gemini LLM service returns timeout, or API keys are invalid.
* **First Failure**: `GeminiProvider.generate_text()` or `OpenAIProvider.generate_text()` returns empty string or catches connection error.
* **Cascading Downstream Effects**:
  1. `tasks.py` `generate_executive_summary` receives empty text response from AI provider.
  2. The function falls back to static template generation: `"Incident involving {ip} resulted in {sev} severity alert. Manual review required."`
  3. The automated PDF report builder writes the template text to the report database.
  4. Analyst views generated report and receives static text instead of AI threat narrative.
* **Verification Evidence**: `C:\Users\15arg\mini-soc-defense-platform\dfnetx_core\ai_layer\tasks.py` Line 17-20 (fallback logic).
* **Status**: **Verified by Code**.
