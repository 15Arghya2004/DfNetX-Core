# DfNetX V10 — Verification & Validation Matrix

This matrix maps out the specific test checks required to validate the stability, execution safety, and database interfaces of every subsystem.

---

## 1. Verification Matrix

| Subsystem Name | Boot Check | Runtime Check | Thread Check | Database Check | Queue Check | REST Check | WebSocket Check | Frontend Check | Docker Check | Collector Check |
|---|---|---|---|---|---|---|---|---|---|---|
| **Config & Settings** | Class parses env | Cache matches key | None | None | None | None | None | None | Secrets mapped | None |
| **EventStore (DB)** | File exists check | Conn opens | Connection pool | Read/write test | None | None | None | None | Volume mounts | None |
| **EventBus** | Schema generated | Publisher test | Polling thread | Transaction check | SQL rows query | None | None | None | Volume mounts | None |
| **Normalization** | imports models | normalization test | None | None | None | None | None | None | None | None |
| **Threat Engine** | Load rules pack | Trigger alert | Observer running | Query alerts table | None | Ingest HTTP post| Alert broadcast | Feed updates | Container up | Logs tails |
| **Prediction Engine** | Load graph/maps | Generate forecast | None | predictions.db | learning queue | `/forecast` endpoint| Forecast updates | Widget updates | Container up | None |
| **Correlation Engine** | Load active chains | Promote incident | cleanup loop | write incidents table | None | `/correlated` | Incident broadcast | Widget updates | Container up | None |
| **SOAR Engine** | Defer init check | Playbook execution| Workers running | soar_audit.db | playbook queue | `/soar/audit` | None | Log audit view | Container up | Active response |
| **Investigation** | Studio init | AI summary test | Worker running | investigations.db | job queue | `/generate/{ip}` | None | PDF download | Container up | None |
| **AI Layer** | check providers | generate text | None | None | None | None | None | Summary render | Keys configured | None |
| **Connector Framework**| discover mods | enrich IP lookup | None | None | None | `/connectors/` | None | Config toggle | None | None |
| **Rule Studio** | compile default | hot reload test | Observer running | None | None | `/rules/test` | None | Rule editor CRUD| None | None |
| **Suppression** | read whitelists | check suppression | None | events.db | None | `/suppressions` | None | Whitelist view | None | None |
| **Collectors** | check input log | tail poll loop | Main thread | None | None | POST endpoint | None | None | Read-only volumes| Log tails |
| **Dashboard UI** | Server boots | Route handlers | Uvicorn ASGI | Read tables | WS queues | Gateway proxy | `/ws/live` hand| Page interactive | Network bridge | Collector streams |

---

## 2. Validation Execution Procedures

### Boot Verification
* Run `python main.py` or run `docker compose up dfnetx-core` and monitor startup logs to ensure there are no Python tracebacks or `EventBus not initialized` warnings.

### Runtime Verification
* Execute `python validation/test_dfnetx_v8.py` to check the core integrations (EventNormalizer, ThreatEngine, ML RiskScorer, SuppressionEngine, SOAREngine workers, PredictionEngine, and InvestigationStudioEngine).

### API Verification
* Run `python validation/test_dfnetx_v7.py` to confirm that all 10 live API endpoints (Health, Ingest, Forecast, Trigger, Connectors, Rule CRUD, Events, AI Graceful Absence, Security Readiness, and History) return HTTP 200 Success.
