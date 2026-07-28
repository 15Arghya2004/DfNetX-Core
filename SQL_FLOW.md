# DfNetX V10 — SQL Database Schemas & Queries Reference

This document maps all SQLite database schemas, table structures, indexes, inserts, updates, and select queries verified in the codebase.

---

## 1. Database Table Directory

### A. Database `event_bus/events.db`
* **Table**: `events`
* **Schema**:
```sql
CREATE TABLE IF NOT EXISTS events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    topic       TEXT    NOT NULL,
    payload     TEXT    NOT NULL,
    created_at  TEXT    DEFAULT (datetime('now', 'utc'))
)
```
* **Indexes**:
```sql
CREATE INDEX IF NOT EXISTS idx_topic ON events(topic)
```
* **Core Queries**:
  - Insert: `INSERT INTO events (topic, payload) VALUES (?, ?)`
  - Select: `SELECT id, payload FROM events WHERE topic = ? AND id > ? ORDER BY id ASC`
  - Get Max ID: `SELECT MAX(id) FROM events`

### B. Database `events.db` (Primary Store)
* **Table**: `raw_events`
* **Schema**:
```sql
CREATE TABLE IF NOT EXISTS raw_events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id    TEXT    NOT NULL UNIQUE,
    timestamp   TEXT    NOT NULL,
    payload     TEXT    NOT NULL
)
```
* **Table**: `alerts`
* **Schema**:
```sql
CREATE TABLE IF NOT EXISTS alerts (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id    TEXT    NOT NULL UNIQUE,
    timestamp   TEXT    NOT NULL,
    rule_id     TEXT    NOT NULL,
    rule_name   TEXT    NOT NULL,
    source_ip   TEXT,
    severity    TEXT    NOT NULL,
    risk_score  REAL    NOT NULL,
    payload     TEXT    NOT NULL
)
```
* **Table**: `incidents`
* **Schema**:
```sql
CREATE TABLE IF NOT EXISTS incidents (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id  TEXT    NOT NULL UNIQUE,
    timestamp    TEXT    NOT NULL,
    source_ip    TEXT,
    severity     TEXT    NOT NULL,
    risk_score   REAL    NOT NULL,
    payload      TEXT    NOT NULL
)
```
* **Table**: `correlation_chains`
* **Schema**:
```sql
CREATE TABLE IF NOT EXISTS correlation_chains (
    chain_id     TEXT PRIMARY KEY,
    source_ip    TEXT,
    risk_score   REAL,
    alert_count  INTEGER,
    stage        TEXT,
    payload      TEXT
)
```
* **Core Queries**:
  - Save Correlation Chain: `INSERT OR REPLACE INTO correlation_chains (chain_id, source_ip, risk_score, alert_count, stage, payload) VALUES (?, ?, ?, ?, ?, ?)`
  - Get Active Chains: `SELECT * FROM correlation_chains`
  - Fetch Top Attackers: `SELECT source_ip, COUNT(*) as alert_cnt, AVG(risk_score) as avg_risk FROM alerts GROUP BY source_ip ORDER BY alert_cnt DESC LIMIT ?`
  - Fetch Metrics: `SELECT COUNT(*) FROM raw_events`, `SELECT COUNT(*) FROM alerts`, `SELECT DISTINCT source_ip FROM alerts`

### C. Database `predictions.db`
* **Table**: `predictions`
* **Schema**:
```sql
CREATE TABLE IF NOT EXISTS predictions (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    source_ip  TEXT    NOT NULL,
    forecast   TEXT    NOT NULL,
    created_at TEXT    DEFAULT (datetime('now', 'utc'))
)
```
* **Core Queries**:
  - Save Forecast: `INSERT INTO predictions (source_ip, forecast) VALUES (?, ?)`

### D. Database `investigations.db`
* **Table**: `reports`
* **Schema**:
```sql
CREATE TABLE IF NOT EXISTS reports (
    report_id    TEXT PRIMARY KEY,
    source_ip    TEXT    NOT NULL,
    incident_id  TEXT    NOT NULL,
    severity     TEXT    NOT NULL,
    policy       TEXT    NOT NULL,
    payload      TEXT    NOT NULL,
    created_at   TEXT    DEFAULT (datetime('now', 'utc'))
)
```
* **Table**: `cases`
* **Schema**:
```sql
CREATE TABLE IF NOT EXISTS cases (
    case_id      TEXT PRIMARY KEY,
    incident_id  TEXT,
    title        TEXT,
    source_ip    TEXT,
    severity     TEXT,
    status       TEXT    DEFAULT 'open',
    assigned_to  TEXT,
    created_at   TEXT    DEFAULT (datetime('now', 'utc')),
    updated_at   TEXT
)
```
* **Core Queries**:
  - Create Case: `INSERT INTO cases (case_id, incident_id, title, source_ip, severity) VALUES (?, ?, ?, ?, ?)`
  - Update Case Status: `UPDATE cases SET status = ?, updated_at = ? WHERE case_id = ?`

### E. Database `soar_audit.db`
* **Table**: `soar_actions`
* **Schema**:
```sql
CREATE TABLE IF NOT EXISTS soar_actions (
    action_id        TEXT PRIMARY KEY,
    incident_id      TEXT,
    action_type      TEXT,
    target           TEXT,
    status           TEXT,
    simulation_mode  BOOLEAN,
    payload          TEXT,
    timestamp        TEXT
)
```
* **Core Queries**:
  - Insert action: `INSERT INTO soar_actions (action_id, incident_id, action_type, target, status, simulation_mode, payload, timestamp) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`

### F. Database `ml_engine/registry.db`
* **Table**: `model_registry`
* **Schema**:
```sql
CREATE TABLE IF NOT EXISTS model_registry (
    version             TEXT PRIMARY KEY,
    algorithm           TEXT NOT NULL,
    trained_at          TEXT NOT NULL,
    feature_schema_ver  TEXT NOT NULL,
    metrics             TEXT NOT NULL,
    checkpoint_path     TEXT NOT NULL,
    active              INTEGER DEFAULT 0
)
```
* **Core Queries**:
  - Register model: `INSERT OR REPLACE INTO model_registry (version, algorithm, trained_at, feature_schema_ver, metrics, checkpoint_path, active) VALUES (?, ?, ?, ?, ?, ?, 0)`
  - Set active champion: `UPDATE model_registry SET active = 1 WHERE version = ?`
