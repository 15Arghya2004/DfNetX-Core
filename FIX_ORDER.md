# DfNetX V10 — Dependency-Ordered Remediation Sequence

This document defines the strict, dependency-ordered plan for executing codebase fixes. Upstream blockers must be resolved in order before downstream components are touched.

---

## 1. Remediation Stages Flow

```mermaid
graph TD
    Stage1[Stage 1: Boot Blockers] -->|Server Starts Without Errors| Stage2[Stage 2: Core Configurations]
    Stage2 -->|Engines Ready & Registered| Stage3[Stage 3: Data Store Integrations]
    Stage3 -->|APIs Connected to Databases| Stage4[Stage 4: UI Polling & Sync]
    Stage4 -->|Dashboard Fully Dynamic| Stage5[Stage 5: Security Hardening]
```

---

## 2. Order of Executing Fixes

### STAGE 1: BOOT BLOCKERS (Must be resolved first for FastAPI to initialize)

#### 1. Fix 1: Defer SOAREngine Initialization (Race Condition Blocker)
* **Subsystem**: EventBus & SOAR Engine
* **Upstream Dependency**: SQLite event bus database must exist before `EventSubscriber` can start polling.
* **Remediation**:
  - Modify `soar_routes.py` to import and call `get_soar_engine()` lazily inside endpoints instead of executing `soar_engine = SOAREngine()` at module import time.
  - Implement the thread-safe lazy-initializer function `get_soar_engine()` in `soar_engine.py`.

#### 2. Fix 2: Correct Syntax Error in Connector Routes
* **Subsystem**: Connector Framework Router
* **Upstream Dependency**: FastAPI router module loader.
* **Remediation**:
  - Open `dfnetx_core/api/connector_routes.py` at line 10 and replace `staatus_code=503` with `status_code=503`.

---

### STAGE 2: CORE CONFIGURATIONS (Enables missing engines and capabilities)

#### 3. Fix 3: Initialize Rule Tester in Lifespan Context
* **Subsystem**: Rule Define Studio API
* **Upstream Dependency**: FastAPI application start.
* **Remediation**:
  - Open `main.py` and add the initialization `engines.rule_tester = RuleStudio(settings.rules_dir)` inside the FastAPI startup `lifespan` manager block.
  - This ensures that when the rule testing route `/api/v1/rules/test` checks for `request.app.state.engines.rule_tester`, the singleton is populated rather than returning a `503 Service Unavailable`.

---

### STAGE 3: DATA STORE INTEGRATIONS (Connects decoupled backend engines to REST APIs)

#### 4. Fix 4: Connect predictions API to the correct PredictionStore
* **Subsystem**: Attack Forecasting & Predictions Dashboard
* **Upstream Dependency**: Prediction Engine writes to `predictions.db`.
* **Remediation**:
  - Modify `dashboard_routes.py` to query `PredictionStore` (`predictions.db`) directly to pull forecasting data, replacing the current invalid query to the central `EventStore` (`events.db`) `prediction` table.

---

### STAGE 4: CLIENT INTERFACE & DASHBOARD POLLING (Enables dynamic UI data updates)

#### 5. Fix 5: Add fetchCorrelations() to Dashboard Polling
* **Subsystem**: Dashboard Overview UI
* **Upstream Dependency**: Incident API endpoints.
* **Remediation**:
  - Open `dashboard/index.html` and add `await fetchCorrelations();` inside the dashboard's main `init()` sequence. This updates the "Correlated Incidents" card when the page is loaded, rather than keeping it static at `0`.

---

### STAGE 6: SECURITY HARDENING (Secures the endpoints once stable)

#### 6. Fix 6: Inject Role-Based Access Control Dependencies
* **Subsystem**: Security & API Routers
* **Upstream Dependency**: Verified working API endpoints.
* **Remediation**:
  - Add `Depends(require_admin)` and `Depends(require_soc_analyst)` dependencies to endpoints in `rule_routes.py`, `incident_routes.py`, `investigation_routes.py`, etc., preventing unauthenticated external access.
