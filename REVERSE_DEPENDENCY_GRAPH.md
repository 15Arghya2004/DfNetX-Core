# DfNetX V10 — Reverse Dependency Graph

This document details the reverse dependency relationships (which downstream subsystems import, execute, or rely on a given upstream component) across the DfNetX platform.

---

## 1. Reverse Dependency Mapping Matrix

The table below traces references from base core classes back to their importing dependents:

| Target Subsystem | Imported/Used By (Subsystem & Class Path) | Interface / Binding Point | Verification Evidence |
|---|---|---|---|
| **Config & Settings** | `storage.event_store.py` (`EventStore`) | Settings configuration parameters | `from dfnetx_core.config.settings import get_settings` |
| | `event_bus.bus.py` (`EventPublisher` / `Subscriber`) | Database storage paths | `from dfnetx_core.config.settings import get_settings` |
| | `threat_engine.engine.py` (`DfNetXThreatEngine`) | Rules pack lookup directory | `from dfnetx_core.config.settings import get_settings` |
| | `response_engine.soar_engine.py` (`SOAREngine`) | Auditing directory paths | `from dfnetx_core.config.settings import get_settings` |
| | `main.py` (Server startup context) | Server hosting host/port | `settings = get_settings()` |
| **EventStore (SQLite)** | `api.dashboard_routes.py` (Metrics and stats endpoints) | Queries raw logs/alerts | `from dfnetx_core.storage.event_store import get_event_store` |
| | `api.ws_routes.py` (WS metrics broadcaster) | Polls for new alerts | `from dfnetx_core.storage.event_store import get_event_store` |
| | `threat_engine.correlation.correlation_engine.py` | Reloads active incident chains | `from dfnetx_core.storage.event_store import get_event_store` |
| | `event_bus.subscribers.py` (Event wires callbacks) | Persists alerts on trigger | `from dfnetx_core.storage.event_store import get_event_store` |
| **EventBus (Bus)** | `main.py` (Lifespan app initialization) | Invokes SQLite bus configuration | `from dfnetx_core.event_bus.bus import init_bus` |
| | `event_bus.subscribers.py` (System startup hooks) | Subscribes engines to queues | `from dfnetx_core.event_bus.bus import EventSubscriber` |
| | `response_engine.soar_engine.py` (`SOAREngine`) | Listens on `"soar.trigger"` | `from dfnetx_core.event_bus.bus import EventSubscriber` |
| | `threat_engine.correlation.correlation_engine.py` | Publishes incident updates | `from dfnetx_core.event_bus.bus import EventPublisher` |
| **Normalization** | `threat_engine.engine.py` (`DfNetXThreatEngine`) | Normalizes raw queue events | `from dfnetx_core.normalization.normalizer import EventNormalizer` |
| | `api.threat_routes.py` (Raw ingestion endpoint) | Checks event source detection | `from dfnetx_core.normalization.normalizer import EventNormalizer` |
| **Rule Studio** | `threat_engine.engine.py` (`DfNetXThreatEngine`) | Evaluates rules pack conditions | `from dfnetx_core.rule_define_studio.studio import RuleStudio` |
| | `api.rule_routes.py` (CRUD routes) | Manages custom rules | `from dfnetx_core.rule_define_studio.studio import RuleStudio` |
| | `main.py` (Startup rule tester mock) | Rule dry-run testing API | `from dfnetx_core.rule_define_studio.studio import RuleStudio` |
| **SOAR Engine** | `api.soar_routes.py` (Remediation API) | Pulls audit logs / triggers playbooks | `from dfnetx_core.response_engine.soar_engine import get_soar_engine` |
| **MLEngine** | `threat_engine.engine.py` (`DfNetXThreatEngine`) | Fetches alert risk probability | `from dfnetx_core.ml_engine.engine import MLEngine` |

---

## 2. Dynamic Reverse Triggers

- **Collector to Ingest Route**: `wazuh_collector.py` and `suricata_collector.py` depend on the FastAPI `/threat/events/ingest` HTTP route interface.
- **WebSocket Route to Event Store**: When `/ws/live` receives a client browser connection, it creates a persistent loop that queries `EventStore` at `/api/ws_routes.py#L51` every 1 second.
- **Incident Promotion to Report Studio**: When `CorrelationEngine` publishes a promoted incident to the event bus, the `subscribers.py` callback triggers `InvestigationStudioEngine.trigger_investigation()` dynamically.
