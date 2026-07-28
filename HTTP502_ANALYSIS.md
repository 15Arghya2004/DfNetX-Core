# DfNetX V10 — HTTP 502 & 503 Endpoint Failure Analysis

This document details the upstream blocker causes behind HTTP 502 (Bad Gateway) and HTTP 503 (Service Unavailable) errors observed at runtime on the DfNetX platform.

---

## 1. Upstream Blocker Matrix for 502/503 Errors

| Endpoint Path | Method | Error Code | First Failure (Root Cause Blocker) | Downstream Cascading Impact | Verification Evidence |
|---|---|---|---|---|---|
| `/api/v1/rules/test` | POST | **503** | `rule_tester` singleton is never initialized in `main.py`. | The route checks `request.app.state.engines.rule_tester` -> retrieves `None` -> raises `HTTPException(status_code=503)`. | `rule_routes.py` Line 63-66 |
| `/api/v1/connectors/` | GET | **500 / 502** | Syntax typo `staatus_code` inside `connector_routes.py`. | If registry fails, route raises exception -> Python throws `TypeError` -> Uvicorn crashes handler -> Nginx reports `502 Bad Gateway` (if server crashes completely). | `connector_routes.py` Line 10 |
| `/api/v1/ws/live` | WS | **Disconnect** | SQLite bus database is not initialized during router import. | Module import triggers `SOAREngine` creation -> triggers `EventSubscriber` polling -> raises `RuntimeError` before `init_bus()` runs. | Uvicorn console startup traces |

---

## 2. Root Failure Analysis & Blockers Chain

### Blocker 1: Missing RuleTester Singleton Initialization
- **Scenario**: Analyst accesses Rule Studio and attempts to test a detection rule.
- **Upstream Blocker**: `main.py` starts the platform engines but omits `engines.rule_tester = RuleStudio(settings.rules_dir)`.
- **First Failure**: `getattr(request.app.state.engines, "rule_tester", None)` returns `None` inside `rule_routes.py` Line 63.
- **Downstream Failure**: The router raises `503 Service Unavailable`, blocking the analyst from verifying rule behaviors.
- **Status**: **Verified by Code**.

### Blocker 2: Module-Level Import Race Condition
- **Scenario**: FastAPI server process starts up.
- **Upstream Blocker**: Router modules are imported by Uvicorn before the FastAPI lifespan handler can run.
- **First Failure**: The global statement `soar_engine = SOAREngine()` inside `soar_routes.py` executes. This instantiates `EventSubscriber` which queries `event_bus/events.db` before `init_bus()` executes.
- **Downstream Failure**: Python raises a `RuntimeError` or `sqlite3.OperationalError` at boot, causing uvicorn to crash or log a loop of subscriber polling errors.
- **Status**: **Verified by Code & Runtime** (verified by startup console logs).

### Blocker 3: Syntax Typo in HTTP Exception Parameter
- **Scenario**: Registry connector offline event occurs.
- **Upstream Blocker**: Developer mistyped parameter as `staatus_code=503` in `connector_routes.py`.
- **First Failure**: Registry checks fail, and the route attempts to throw an exception.
- **Downstream Failure**: Python throws a `TypeError: HTTPException.__init__() got an unexpected keyword argument 'staatus_code'`. The HTTP exception handler fails, resulting in a server crash (HTTP 500/502).
- **Status**: **Verified by Code**.
