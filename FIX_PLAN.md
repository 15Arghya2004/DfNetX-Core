# DfNetX V10 — Remediation Plan (Fix Plan)

This document provides exact, actionable instructions and code modifications required to resolve all architectural, logical, and security issues identified in [ISSUES.md](file:///c:/Users/15arg/mini-soc-defense-platform/ISSUES.md).

---

## 1. Fixing Syntax Bugs & Typo Crashes

### Fix 1.1: Resolve `staatus_code` typo in `connector_routes.py`
- **Action**: Correct `staatus_code` to `status_code`.
- **Target File**: [connector_routes.py](file:///c:/Users/15arg/mini-soc-defense-platform/dfnetx_core/api/connector_routes.py#L10)
- **Code Modification**:
```diff
-        raise HTTPException(staatus_code=503, detail="Connector Registry offline")
+        raise HTTPException(status_code=503, detail="Connector Registry offline")
```

---

## 2. Completing Engines & Abstractions

### Fix 2.1: Initialize `rule_tester` in `main.py` Startup Lifespan
- **Action**: Instantiate the `RuleStudio` testing engine and assign it to the singleton state container on startup.
- **Target File**: [main.py](file:///c:/Users/15arg/mini-soc-defense-platform/main.py#L42)
- **Code Modification** (inside `lifespan` context manager):
```diff
     # 2. Initialize Core Engines
     engines.threat = DfNetXThreatEngine()
     engines.prediction = PredictionEngine()
     engines.investigation = InvestigationStudioEngine()
+    engines.rule_tester = RuleStudio(settings.rules_dir)
```

---

## 3. Resolving Disconnected / Broken Pipelines

### Fix 3.1: Connect predictions API to the correct PredictionStore database
- **Action**: Modify `dashboard_routes.py` to query `PredictionStore` (`predictions.db`) instead of the default `EventStore` (`events.db`), so that the "Threat Forecast" card displays real-time forecasts.
- **Target File**: [dashboard_routes.py](file:///c:/Users/15arg/mini-soc-defense-platform/dfnetx_core/api/dashboard_routes.py#L103)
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
- **Target File**: [soar_routes.py](file:///c:/Users/15arg/mini-soc-defense-platform/dfnetx_core/api/soar_routes.py#L9)
- **Code Modification**:
```diff
-soar_engine = SOAREngine()
+from dfnetx_core.response_engine.soar_engine import get_soar_engine
```
- **Target File**: [soar_engine.py](file:///c:/Users/15arg/mini-soc-defense-platform/dfnetx_core/response_engine/soar_engine.py#L284)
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

---

## 4. Securing Exposed API Endpoints

### Fix 4.1: Enforce Role-Based Access Control Dependencies
- **Action**: Inject FastAPI dependencies (`Depends(require_soc_analyst)` or `Depends(require_admin)`) into routes that modify settings or view sensitive data.
- **Target Files**:
  - `dfnetx_core/api/rule_routes.py`
  - `dfnetx_core/api/incident_routes.py`
  - `dfnetx_core/api/investigation_routes.py`
- **Code Modification** (Example inside [rule_routes.py](file:///c:/Users/15arg/mini-soc-defense-platform/dfnetx_core/api/rule_routes.py#L18)):
```diff
 @router.post("/")
-async def create_rule(request: Request, payload: RulePayload):
+async def create_rule(request: Request, payload: RulePayload, user: dict = Depends(require_admin)):
```
- **Code Modification** (Example inside [incident_routes.py](file:///c:/Users/15arg/mini-soc-defense-platform/dfnetx_core/api/incident_routes.py#L12)):
```diff
 @router.get("/{incident_id}")
-async def get_incident(request: Request, incident_id: str):
+async def get_incident(request: Request, incident_id: str, user: dict = Depends(require_soc_analyst)):
```
