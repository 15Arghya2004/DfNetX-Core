# DfNetX V10 — Dependency-Ordered Remediation Sequence

This document outlines the strict, 11-stage engineering remediation sequence required to resolve all architectural defects, logic bugs, data pipeline disconnections, and security gaps in the DfNetX platform.

---

## STAGE 0: Runtime Evidence Collection (Pre-flight Verification)
- **Objective**: Establish the baseline status of all system components.
- **Verification Commands**:
  - Check files and directories existence.
  - Verify Python environment and dependencies (`python -m pytest --version`).
  - Read log paths to ensure collector sources are ready.

---

## STAGE 1: Boot Recovery (Resolves immediate server boot blockers)

### Fix 1.1: Defer SOAREngine Initialization (Race Condition Blocker)
* **Priority**: **CRITICAL (P0)**
* **Reason**: Prevents immediate FastAPI server import crashes and warning loops during boot.
* **Dependencies**: SQLite database tables creation.
* **Risk**: Low (simply defers initialization until called).
* **Files**:
  - [soar_routes.py](file:///c:/Users/15arg/mini-soc-defense-platform/dfnetx_core/api/soar_routes.py#L9)
  - [soar_engine.py](file:///c:/Users/15arg/mini-soc-defense-platform/dfnetx_core/response_engine/soar_engine.py#L284)
* **Classes**: `SOAREngine`
* **Functions**: `get_soar_engine()`
* **Code Changes**:
```diff
# dfnetx_core/api/soar_routes.py
-soar_engine = SOAREngine()
+from dfnetx_core.response_engine.soar_engine import get_soar_engine
```
```python
# dfnetx_core/response_engine/soar_engine.py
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
* **Validation**: Run FastAPI server locally (`python main.py`) and ensure no `Poll error: EventBus not initialized` warning appears on startup.
* **Rollback**: Revert to global import-time instantiation `soar_engine = SOAREngine()`.
* **Regression Tests**: Run `python validation/test_soar_engine.py`.

### Fix 1.2: Correct Syntax Typo in `connector_routes.py`
* **Priority**: **HIGH (P1)**
* **Reason**: Prevents unhandled thread crash (HTTP 500) if the registry goes offline.
* **Dependencies**: None.
* **Risk**: Negligible.
* **Files**: [connector_routes.py](file:///c:/Users/15arg/mini-soc-defense-platform/dfnetx_core/api/connector_routes.py#L10)
* **Classes**: None.
* **Functions**: `list_connectors`
* **Code Changes**:
```diff
-        raise HTTPException(staatus_code=503, detail="Connector Registry offline")
+        raise HTTPException(status_code=503, detail="Connector Registry offline")
```
* **Validation**: Force connector registry offline (e.g. rename the config path) and query `/api/v1/connectors/`. Verify it returns a clean HTTP 503 instead of crashing.
* **Rollback**: Revert `status_code` to `staatus_code`.
* **Regression Tests**: Run `/api/v1/connectors/` endpoint test.

---

## STAGE 2: Database Recovery (Ensures schema consistency)

### Fix 2.1: Implement Write Retry Loop or WAL Mode for SQLite
* **Priority**: **HIGH (P1)**
* **Reason**: Resolves sqlite database locking errors under high eps ingestion.
* **Dependencies**: None.
* **Risk**: Low.
* **Files**: [event_store.py](file:///c:/Users/15arg/mini-soc-defense-platform/dfnetx_core/storage/event_store.py)
* **Classes**: `EventStore`
* **Functions**: `_connect`
* **Code Changes**:
```python
def _connect(self) -> sqlite3.Connection:
    conn = sqlite3.connect(self.db_path, timeout=30.0) # Increase timeout to 30 seconds
    conn.execute("PRAGMA journal_mode=WAL") # Enable Write-Ahead Logging
    conn.row_factory = sqlite3.Row
    return conn
```
* **Validation**: Run high throughput event injection test script and monitor for locking exceptions.
* **Rollback**: Remove `PRAGMA journal_mode=WAL` and restore standard timeout parameters.
* **Regression Tests**: Run `python validation/test_correlation_persist.py` and `test_e2e_pipeline.py`.

---

## STAGE 3: Core Engine Recovery (Restores missing abstractions)

### Fix 3.1: Register RuleTester inside FastAPI Lifespan startup
* **Priority**: **HIGH (P1)**
* **Reason**: Resolves HTTP 503 Service Unavailable when calling rule simulation tests.
* **Dependencies**: FastAPI startup hook.
* **Risk**: Low.
* **Files**: [main.py](file:///c:/Users/15arg/mini-soc-defense-platform/main.py#L42)
* **Classes**: `RuleStudio`
* **Functions**: `lifespan`
* **Code Changes**:
```diff
     # 2. Initialize Core Engines
     engines.threat = DfNetXThreatEngine()
     engines.prediction = PredictionEngine()
     engines.investigation = InvestigationStudioEngine()
+    engines.rule_tester = RuleStudio(settings.rules_dir)
```
* **Validation**: Execute POST query to `/api/v1/rules/test` and check if it runs a dry-run rule match.
* **Rollback**: Remove `engines.rule_tester` assignment from `main.py`.
* **Regression Tests**: Run rule testing API validations.

---

## STAGE 4: REST API Recovery (Re-links broken data queries)

### Fix 4.1: Connect predictions API to PredictionStore
* **Priority**: **HIGH (P1)**
* **Reason**: Resolves predictions data pipeline disconnect. Reads forecasts from `predictions.db` instead of `events.db`.
* **Dependencies**: `PredictionStore`.
* **Risk**: Low.
* **Files**: [dashboard_routes.py](file:///c:/Users/15arg/mini-soc-defense-platform/dfnetx_core/api/dashboard_routes.py#L103)
* **Classes**: `PredictionStore`
* **Functions**: `get_predictions`
* **Code Changes**:
```diff
 @router.get("/predictions")
 async def get_predictions(limit: int = Query(50, ge=1, le=200)):
-    store = _event_store()
-    predictions = store.get_predictions(limit=limit)
+    from dfnetx_core.prediction_engine.storage.prediction_store import PredictionStore
+    p_store = PredictionStore()
+    predictions = p_store.get_all()[:limit]
```
* **Validation**: Ingest alert, wait for forecast write, query `/api/v1/dashboard/predictions`, and verify it returns real forecast data.
* **Rollback**: Revert query target back to `_event_store()`.
* **Regression Tests**: Run live predictions query tests.

---

## STAGE 5: Collectors (Ensures ingestion stream health)
- **Objective**: Verify collector tail scripts can process alerts.
- **Action**: Check `wazuh-collector` and `suricata-collector` logs to ensure they read files successfully and call API endpoints.

---

## STAGE 6: Dashboard (UI synchronization fixes)

### Fix 6.1: Add fetchCorrelations() to Dashboard Polling
* **Priority**: **MEDIUM (P2)**
* **Reason**: Resolves staticOverview Incidents KPI card remaining at 0.
* **Dependencies**: None.
* **Risk**: Low.
* **Files**: `dashboard/index.html`
* **Code Changes**:
```javascript
async function init() {
    await fetchMetrics();
    await fetchTopAttackers();
    await fetchForecasts();
    await fetchCorrelations(); // Update card on load
}
```
* **Validation**: Load dashboard main screen and confirm the "Correlated Incidents" metric updates on refresh.
* **Rollback**: Remove `await fetchCorrelations();` from `init()`.
* **Regression Tests**: Monitor page load console logs.

---

## STAGE 7: WebSocket (Ensures client streams stability)
- **Objective**: Verify WebSocket connection lifecycle handles drops.
- **Action**: Test connection drop recovery mechanisms in `dashboard/index.html` inline JS scripts.

---

## STAGE 8: Security (Enforces access control)

### Fix 8.1: Inject RBAC dependencies on Router endpoints
* **Priority**: **HIGH (P1)**
* **Reason**: Resolves major vulnerability where administrative and case metrics are open to unauthenticated users.
* **Dependencies**: FastAPI Bearer Auth.
* **Risk**: Medium (improper key configuration will block API requests).
* **Files**:
  - `dfnetx_core/api/rule_routes.py`
  - `dfnetx_core/api/incident_routes.py`
  - `dfnetx_core/api/investigation_routes.py`
* **Code Changes**:
```python
# dfnetx_core/api/rule_routes.py
@router.post("/")
async def create_rule(
    request: Request,
    payload: RulePayload,
    user: dict = Depends(require_admin) # Added dependency wrapper
):
```
* **Validation**: Attempt to POST rule without header token and verify API returns HTTP 401 Unauthorized.
* **Rollback**: Remove the `Depends` parameter from route parameters.
* **Regression Tests**: Run security check script.

---

## STAGE 9: Regression Testing
- **Objective**: Execute automated unit tests.
- **Action**: Run `python -m pytest` to check engine regressions.

---

## STAGE 10: Production Validation
- **Objective**: Execute e2e live checks.
- **Action**: Run `python validation/test_dfnetx_v7.py` to confirm 10/10 endpoints return success.
