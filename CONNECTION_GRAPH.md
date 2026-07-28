# DfNetX V10 — Connection Graph and Interface Reference

This document maps all interfaces, ports, API routes, and configuration variables that link the components of the DfNetX platform.

---

## 1. Network Interfaces & Ports Map

The table below outlines the network sockets listening on the host and within the Docker networks:

| Port | Protocol | Binding Source | Binding Destination | Description / Purpose |
|---|---|---|---|---|
| **80** | TCP | Host Interface (`0.0.0.0`) | `dashboard` (Nginx) | Frontend Dashboard web interface |
| **8000** | TCP | `dfnetx-core` / Host | Internal | FastAPI backend REST API and WebSockets server |
| **8080** | TCP | Host Interface (`0.0.0.0`) | `dvwa` | Target vulnerable application (DVWA) |
| **1514** | UDP | Host Interface (`0.0.0.0`) | `wazuh-manager` | Wazuh agent secure communication |
| **1515** | TCP | Host Interface (`0.0.0.0`) | `wazuh-manager` | Wazuh agent registration |
| **514** | UDP | Host Interface (`0.0.0.0`) | `wazuh-manager` | Syslog listener for network devices |
| **55000** | TCP | Host Interface (`0.0.0.0`) | `wazuh-manager` | Wazuh Manager REST API |

---

## 2. API Reference & Routing Matrix

All backend routing prefix is `/api/v1`.

### A. Dashboard & Metrics Endpoints (`dashboard_routes.py`)
- `GET /api/v1/dashboard/metrics` — Aggregate stats (events, alerts, risk).
- `GET /api/v1/dashboard/events` — Paginated list of raw events.
- `GET /api/v1/dashboard/alerts` — Paginated list of threat alerts.
- `GET /api/v1/dashboard/correlated` — List of promoted correlation incidents.
- `GET /api/v1/dashboard/predictions` — Retrieves forecast path analysis records.
- `GET /api/v1/dashboard/investigations` — Fetches list of generated AI reports.
- `GET /api/v1/dashboard/timeline` — Unified incident timeline stream.
- `GET /api/v1/dashboard/top-attackers` — Attackers sorted by severity count.
- `GET /api/v1/dashboard/top-targets` — Targets sorted by severity count.
- `GET /api/v1/dashboard/search` — Search logs by keywords.
- `GET /api/v1/dashboard/assets` — Network assets and risk context list.
- `GET /api/v1/dashboard/users` — Case analyst accounts list.
- `GET /api/v1/dashboard/status` — Running health of core threads.

### B. Ingestion Interface (`threat_routes.py`)
- `POST /api/v1/threat/events/ingest`
  - **Payload Contract**:
    ```json
    {
      "event": {
        "source": { "ip": "192.168.1.10" },
        "destination": { "ip": "10.0.0.5", "port": 80 },
        "timestamp": "2026-07-27T08:00:00Z",
        "event_type": "web_attack"
      }
    }
    ```
  - **Auth**: Checked via `X-API-Key` header (if enabled).

### C. Attack Forecasting (`prediction_routes.py`)
- `GET /api/v1/predictions/forecast` — General active forecasts.
- `GET /api/v1/predictions/forecast/{source_ip}` — Targeted path analysis for a specific IP.
- `GET /api/v1/predictions/history` — Historical prediction logs list.

### D. Case & Investigation Studio (`investigation_routes.py` and `incident_routes.py`)
- `POST /api/v1/investigations/generate/{source_ip}` — Queue a manual AI report.
- `GET /api/v1/investigations/incidents` — Active incident chains list.
- `GET /api/v1/incidents/{incident_id}` — Get single incident ticket.
- `POST /api/v1/incidents/{incident_id}/assign` — Assign case to analyst.
- `POST /api/v1/incidents/{incident_id}/close` — Update ticket status to closed.
- `GET /api/v1/incidents/{incident_id}/export/json` — Export report details as JSON.
- `GET /api/v1/incidents/{incident_id}/export/pdf` — Generates and downloads PDF report.

### E. Rule Studio & Custom Rules (`rule_routes.py`)
- `GET /api/v1/rules/` — List all loaded rules.
- `POST /api/v1/rules/` — Create a custom detection rule.
- `GET /api/v1/rules/{rule_id}` — Get a rule by ID.
- `DELETE /api/v1/rules/{rule_id}` — Delete a rule.
- `POST /api/v1/rules/test` — Simulate a dry-run event match.

### F. Threat Intel & Connectors (`connector_routes.py`)
- `GET /api/v1/connectors/` — List dynamic connectors state.
- `POST /api/v1/connectors/{connector_name}/enable` — Enable dynamic connector.
- `POST /api/v1/connectors/{connector_name}/disable` — Disable dynamic connector.
- `GET /api/v1/connectors/enrich/{ip}` — Trigger enrichment lookup.

### G. Remediation Actions (`soar_routes.py`)
- `GET /api/v1/soar/audit` — List SOAR action logs.
- `POST /api/v1/soar/execute` — Manually trigger remediation action.

### H. Alarm Suppressions (`suppression_routes.py`)
- `GET /api/v1/suppressions/` — List suppression rules.
- `POST /api/v1/suppressions/` — Add IP, rule, or window whitelist.
- `DELETE /api/v1/suppressions/{suppression_id}` — Delete whitelist rule.

### I. Real-time Streaming WebSockets (`ws_routes.py`)
- `WS /api/v1/ws/live`
  - **Broadcast Protocol**: Pushes continuous JSON messages when events are parsed:
    ```json
    {
      "type": "alert",
      "data": {
        "alert_id": "ALT-123",
        "source_ip": "192.168.1.15",
        "severity": "high",
        "rule_name": "Web SQL Injection Attempt",
        "timestamp": "2026-07-27T08:01:00Z"
      }
    }
    ```

---

## 3. Environment Variable Binding Reference

These configuration variables bind systems together in `.env` and `settings.py`:

| Variable Name | Default Value | Target Component | Connection / Binding Purpose |
|---|---|---|---|
| `DFNETX_API_KEY` | `change-me-strong-random-key` | Core / Collectors | Validates collector requests to `/threat/events/ingest`. |
| `JWT_SECRET_KEY` | `change-me-32-char...` | API Auth Layer | Used to sign and verify analyst sessions. |
| `DFNETX_AUTH_ENABLED`| `true` | FastAPI | Toggles authentication enforcement on routers. |
| `OPENAI_API_KEY` | None | AI Layer / Reports | Used for incident executive summaries & narratives. |
| `GEMINI_API_KEY` | None | AI Layer / Reports | Fallback/primary LLM provider key. |
| `VIRUSTOTAL_API_KEY` | None | VirusTotal Connector| Key used to verify malicious IP signatures. |
| `WAZUH_URL` | None | Wazuh Connector | Connects Wazuh Manager REST API to Dashboard. |
| `DATA_DIR` | `/data` | SQLite Stores | Root mount directory for SQLite databases. |
| `PORT` | `8000` | Uvicorn Server | Port on which the FastAPI application binds. |
