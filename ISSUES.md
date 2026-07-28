# DfNetX V10 — Engineering Audit Findings (Issues)

This document maps all architectural, logical, syntax, security, and integration issues discovered during our complete codebase and runtime verification audit.

---

## 1. Syntax Bugs & Typo Crashes

### Issue 1.1: Typo in `connector_routes.py` Offline Exception
- **File**: [connector_routes.py](file:///c:/Users/15arg/mini-soc-defense-platform/dfnetx_core/api/connector_routes.py#L10)
- **Line**: 10
- **Code**: `raise HTTPException(staatus_code=503, detail="Connector Registry offline")`
- **Impact**: When the `ConnectorRegistry` is failing or offline, calling `/api/v1/connectors/` will crash the thread with a `TypeError: HTTPException.__init__() got an unexpected keyword argument 'staatus_code'` instead of returning a clean 503 error.

---

## 2. Incomplete Features & Missing abstractions

### Issue 2.1: Missing `rule_tester` Engine Singleton
- **File**: [rule_routes.py](file:///c:/Users/15arg/mini-soc-defense-platform/dfnetx_core/api/rule_routes.py#L63)
- **Line**: 63-66
- **Code**:
  ```python
  tester = getattr(request.app.state.engines, "rule_tester", None)
  if not tester:
      raise HTTPException(status_code=503, detail="Rule Tester offline")
  ```
- **Impact**: The rule testing endpoint `/api/v1/rules/test` is permanently broken. During server startup, `main.py` instantiates the `EnginesState` state but never initializes `engines.rule_tester`. Therefore, any simulation run to test a rule fails with a `503 Service Unavailable: Rule Tester offline` response.

### Issue 2.2: Empty `dashboard.js` Asset
- **File**: `dashboard/js/dashboard.js`
- **Impact**: This file is completely empty. Although the frontend dashboard is functional, all JavaScript (which is over 1,300 lines of setup, chart rendering, API polling, and WebSocket manipulation) is located entirely inline within `dashboard/index.html`. This makes it difficult to maintain and violates clean frontend separation of concerns.

---

## 3. Disconnected / Broken Pipelines (Runtime Engine Level)

### Issue 3.1: Disconnected Predictions Table Sync
- **File**: [prediction_service.py](file:///c:/Users/15arg/mini-soc-defense-platform/dfnetx_core/prediction_engine/services/prediction_service.py#L153) and [dashboard_routes.py](file:///c:/Users/15arg/mini-soc-defense-platform/dfnetx_core/api/dashboard_routes.py#L104)
- **Description**:
  - The `PredictionService` processes incoming alerts and writes forecast models to `predictions.db` via `PredictionStore.save()`.
  - However, the dashboard API `/api/v1/dashboard/predictions` (which the UI calls to populate the "Threat Forecast" card) retrieves results by calling `get_predictions()` on the central `EventStore` (`events.db`), querying its internal `prediction` table.
  - No part of the threat or prediction engine ever writes to the `prediction` table in `events.db`. Thus, `/api/v1/dashboard/predictions` is disconnected from the running engine and always returns an empty list, leaving the Threat Forecast card empty in real runtime.

### Issue 3.2: Websocket/EventBus Startup Race Condition
- **File**: [soar_engine.py](file:///c:/Users/15arg/mini-soc-defense-platform/dfnetx_core/response_engine/soar_engine.py#L56) and [main.py](file:///c:/Users/15arg/mini-soc-defense-platform/main.py#L32)
- **Description**:
  - `SOAREngine` is instantiated at module import time inside `soar_routes.py` via `soar_engine = SOAREngine()`.
  - The constructor of `SOAREngine` instantiates `EventSubscriber` and tries to subscribe to `soar.trigger`.
  - Since uvicorn imports all router modules *before* executing FastAPIs `lifespan` handler (where `init_bus()` is run), the event bus database is not yet initialized when `EventSubscriber` is created.
  - This raises an immediate `RuntimeError` inside `_get_db()` and triggers continuous polling errors: `[Subscriber] Poll error: EventBus not initialized. Call init_bus() first.` during startup.

### Issue 3.3: Dashboard Incident KPI not updated by WS or overview Polling
- **File**: `dashboard/index.html`
- **Description**:
  - The Correlated Incidents KPI card (`id="kpi-incidents"`) displays the number of multi-source attacks.
  - However, the WebSocket update loop does not push updates to this card, and the Overview tab polling loop does not refresh it.
  - The value is only fetched when switching manually to the `'view-incidents'` tab (which calls `fetchCorrelations()`). On the main home dashboard, the count remains static at `0` unless the user navigates tabs.

---

## 4. Missing Infrastructure / Stack Gaps

### Issue 4.1: Shuffle SOAR is completely absent
- **Description**: The project's listed stack includes "Shuffle SOAR".
- **Impact**:
  - There is no Shuffle service defined in `docker-compose.yml`.
  - There are no APIs or hook integrations connecting Shuffle to the FastAPI backend.
  - Remediation playbooks are handled locally by a lightweight simulated Python queue (`SOAREngine`) which logs to a local `soar_audit.db` SQLite file.

### Issue 4.2: Keycloak is completely absent
- **Description**: The project's listed stack includes "Keycloak".
- **Impact**:
  - No Keycloak container is configured in `docker-compose.yml`.
  - Authentication in FastAPI is instead managed by a custom bearer token and API-key module (`security/auth.py`).

---

## 5. Security Vulnerabilities & Gaps

### Issue 5.1: Missing Authentication Enforcement on FastAPI Routers
- **Description**:
  - The authentication layer (`require_soc_analyst`, `require_admin`) is imported in all major routers (`rule_routes.py`, `incident_routes.py`, `investigation_routes.py`, `prediction_routes.py`, etc.).
  - However, these dependencies are never actually declared in the route signatures (e.g. `user: dict = Depends(require_admin)`).
  - The only endpoint configuration that actively enforces auth is `suppression_routes.py`.
  - Consequently, critical admin controls (such as manual investigation generation, case status modification, incident details listing, and rules deletion/creation) are exposed publicly to unauthenticated HTTP requests.
