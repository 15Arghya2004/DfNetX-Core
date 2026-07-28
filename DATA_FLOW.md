# DfNetX V10 — End-to-End Log Pipeline & Data Flow

This document details every transition point, schema payload, function call, and runtime thread involved in processing security alerts from Suricata to the analyst's browser.

---

## 1. Complete Log Data Pipeline Flow

```
[Suricata IDS]
   │ (eve.json file write)
   ▼
[suricata_collector.py]
   │ (HTTP POST /threat/events/ingest)
   ▼
[threat_routes.py]
   │ (EventNormalizer.normalize)
   ▼
[normalizer.py] ---> [CanonicalEvent Schema]
   │ (EventPublisher.publish)
   ▼
[SQLite EventBus Queue] (events table)
   │ (EventSubscriber poll loop)
   ▼
[DfNetXThreatEngine] (engine.py) <---> [MLEngine (Risk inference)]
   │ (EventPublisher.publish alert)
   ▼
[SQLite EventBus Queue] (events table)
   │
   ├───► [CorrelationEngine] (correlation_engine.py)
   │         │ (Promote Incident)
   │         ▼
   │     [EventPublisher.publish incident] ---> [SQLite events.db] (incidents table)
   │                                                 │ (WS Broadcaster thread)
   │                                                 ▼
   │                                             [WebSocket /ws/live] ---> [Analyst Browser]
   │
   ├───► [PredictionEngine] (engine.py) ---> [SQLite predictions.db]
   │
   └───► [SOAREngine] (soar_engine.py) ---> [SQLite soar_audit.db]
```

---

## 2. Transition Point (Arrow) Specifications

### Arrow 1: Suricata Alert to Collector
* **File**: `suricata-collector` container / `suricata_collector.py`
* **Function**: `tail_file()` or similar tailing loop.
* **Object**: Raw text line representing alert JSON.
* **JSON Schema**: Suricata EVE json alert format.
* **Return Type**: `dict` parsed via `json.loads()`.
* **Database Tables**: None
* **SQL Queries**: None
* **Runtime Thread**: Main thread of `suricata_collector.py` process.

### Arrow 2: Collector to Ingest Endpoint
* **File**: `dfnetx_core/api/threat_routes.py`
* **Function**: `ingest_event`
* **Object**: `EventPayload` Pydantic model.
* **JSON Schema**: `/threat/events/ingest` payload constraint.
* **Return Type**: `dict` (`{"status": "success", "alerts_generated": N}`)
* **Database Tables**: `raw_events` table (inserts raw log).
* **SQL Queries**: `INSERT INTO raw_events (event_id, timestamp, payload) VALUES (?, ?, ?)`
* **Runtime Thread**: FastAPI Uvicorn ASGI Thread.

### Arrow 3: Ingestion to Normalization
* **File**: `dfnetx_core/normalization/normalizer.py`
* **Function**: `EventNormalizer.normalize`
* **Object**: `CanonicalEvent` Pydantic class.
* **Schema**: `CanonicalEvent` schema structure.
* **Return Type**: `CanonicalEvent` instance.
* **Database Tables**: None
* **SQL Queries**: None
* **Runtime Thread**: FastAPI Uvicorn ASGI Thread.

### Arrow 4: Normalization to SQLite EventBus
* **File**: `dfnetx_core/event_bus/bus.py`
* **Function**: `EventPublisher.publish`
* **Object**: `EventPublisher`
* **JSON Schema**: `{"topic": "events.raw", "payload": CanonicalEvent}`
* **Return Type**: `bool`
* **Database Tables**: `events` table (in `event_bus/events.db`).
* **SQL Queries**: `INSERT INTO events (topic, payload) VALUES (?, ?)`
* **Runtime Thread**: FastAPI Uvicorn ASGI Thread.

### Arrow 5: EventBus to Threat Engine
* **File**: `dfnetx_core/event_bus/subscribers.py`
* **Function**: `poll_loop` callback calling `DfNetXThreatEngine.process_scef_event`
* **Object**: `EventSubscriber`
* **JSON Schema**: Normalized `CanonicalEvent` JSON payload.
* **Return Type**: `List[dict]` representing generated alerts.
* **Database Tables**: `events` table read.
* **SQL Queries**: `SELECT id, payload FROM events WHERE topic = ? AND id > ? ORDER BY id ASC`
* **Runtime Thread**: Event subscriber raw background thread.

### Arrow 6: Threat Engine to ML Scorer
* **File**: `dfnetx_core/ml_engine/inference.py`
* **Function**: `RiskScorer.predict` and `ThreatClassifier.predict`
* **Object**: Feature vector numpy array (`x_vec` of size 26).
* **Return Type**: `float` (risk score) and `str` (tactic category classification).
* **Database Tables**: `model_registry` (checks active ML checkpoint version).
* **SQL Queries**: `SELECT * FROM model_registry WHERE active = 1 LIMIT 1`
* **Runtime Thread**: Event subscriber raw background thread.

### Arrow 7: Threat Engine to SQLite Alert Storage
* **File**: `dfnetx_core/storage/event_store.py`
* **Function**: `EventStore.store_alert`
* **Object**: `EventStore`
* **JSON Schema**: Alert mapping payload containing severity, risk score, and rule name.
* **Return Type**: `str` (alert ID).
* **Database Tables**: `alerts` table in `events.db`.
* **SQL Queries**: `INSERT INTO alerts (alert_id, timestamp, rule_id, rule_name, source_ip, severity, risk_score, payload) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
* **Runtime Thread**: Event subscriber raw background thread.

### Arrow 8: Threat Alert to SQLite EventBus
* **File**: `dfnetx_core/event_bus/bus.py`
* **Function**: `EventPublisher.publish`
* **Object**: `EventPublisher`
* **JSON Schema**: `{"topic": "alerts.generated", "payload": alert_dict}`
* **Return Type**: `bool`
* **Database Tables**: `events` table in `event_bus/events.db`.
* **SQL Queries**: `INSERT INTO events (topic, payload) VALUES (?, ?)`
* **Runtime Thread**: Event subscriber raw background thread.

### Arrow 9: EventBus to Correlation Engine
* **File**: `dfnetx_core/threat_engine/correlation/correlation_engine.py`
* **Function**: `CorrelationEngine.ingest_alert`
* **Object**: `CorrelationEngine`
* **Return Type**: None (promotes incident dynamically to EventStore if threshold met).
* **Database Tables**: `correlation_chains` table update.
* **SQL Queries**: `INSERT OR REPLACE INTO correlation_chains (chain_id, source_ip, risk_score, alert_count, stage, payload) VALUES (?, ?, ?, ?, ?, ?)`
* **Runtime Thread**: Event subscriber alerts background thread.

### Arrow 10: EventBus to Prediction Engine
* **File**: `dfnetx_core/prediction_engine/services/prediction_service.py`
* **Function**: `PredictionService.ingest_alert`
* **Object**: `PredictionService`
* **Return Type**: `dict` (composite forecast).
* **Database Tables**: `predictions` table inside `predictions.db`.
* **SQL Queries**: `INSERT INTO predictions (source_ip, forecast, created_at) VALUES (?, ?, ?)`
* **Runtime Thread**: Event subscriber alerts background thread.

### Arrow 11: Correlation Engine to SQLite Incident Storage
* **File**: `dfnetx_core/storage/event_store.py`
* **Function**: `EventStore.store_incident`
* **Object**: `EventStore`
* **Return Type**: `bool`
* **Database Tables**: `incidents` table in `events.db`.
* **SQL Queries**: `INSERT INTO incidents (incident_id, timestamp, source_ip, severity, risk_score, payload) VALUES (?, ?, ?, ?, ?, ?)`
* **Runtime Thread**: Event subscriber alerts background thread.

### Arrow 12: Correlated Incident to SOAR Engine
* **File**: `dfnetx_core/response_engine/soar_engine.py`
* **Function**: `SOAREngine._handle_soar_trigger`
* **Object**: `SOAREngine`
* **Return Type**: None (enqueues task to worker queue).
* **Database Tables**: `soar_actions` table inside `soar_audit.db` on playbook execution.
* **SQL Queries**: `INSERT INTO soar_actions (action_id, incident_id, action_type, target, status, simulation_mode, payload, timestamp) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
* **Runtime Thread**: SOAR subscriber thread and SOAR worker threads.

### Arrow 13: Correlated Incident to WS live stream
* **File**: `dfnetx_core/api/ws_routes.py`
* **Function**: `websocket_live_feed`
* **Object**: WebSocket connection.
* **JSON Schema**: Live broadcast JSON structure.
* **Return Type**: None (sends frame to browser).
* **Database Tables**: `alerts` / `incidents` queries.
* **SQL Queries**: `SELECT * FROM alerts WHERE id > ?`
* **Runtime Thread**: FastAPI WebSocket connections loop.
