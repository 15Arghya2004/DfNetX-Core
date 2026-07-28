# DfNetX V10 — System Execution Timeline

This document maps the chronology of boot events from the execution of the initial container orchestration command until the dashboard UI is fully interactive in the analyst's browser.

---

## 1. Timeline Chronology

### Phase 1: Infrastructure Initialization (0s - 5s)
1. **Command Execution**: Analyst runs `docker compose up --build`.
2. **Volume Mounts Bind**:
   - Volume `dfnetx-data` binds to `/data` in `dfnetx-core`.
   - Volume `suricata-logs` binds to `/var/log/suricata` in both `suricata` and `suricata-collector`.
   - Volume `wazuh-logs` binds to `/var/ossec/logs` in `wazuh-manager` and `wazuh-collector`.
3. **Bridge Networks Up**:
   - Network `mini-soc-defense-platform_dfnetx-net` is configured (`172.20.0.0/16`).
   - Network `mini-soc-defense-platform_dvwa-net` is configured (`172.21.0.0/16`).
4. **Service Container Start**: Containers `dfnetx-dvwa-db`, `dfnetx-dvwa`, `dfnetx-suricata`, `dfnetx-wazuh`, `dfnetx-core`, and `dfnetx-dashboard` start running.

### Phase 2: Web Server (Nginx) Boot (5s - 8s)
1. **Config Read**: Nginx starts inside `dfnetx-dashboard` and parses `/etc/nginx/nginx.conf`.
2. **Reverse Proxy Ready**: Binds port 80 and begins routing proxy calls to `/api/v1/` -> `http://dfnetx-core:8000`.

### Phase 3: Python FastAPI Boot (8s - 12s)
1. **Uvicorn Start**: Uvicorn executes `python main.py` inside the `dfnetx-core` container.
2. **Module Imports**: Python parses files, triggering router module imports:
   - `connector_routes.py` instantiates global `ConnectorRegistry`.
   - `soar_routes.py` instantiates global `SOAREngine` (triggers event bus sqlite connection error because `init_bus()` is not executed yet).
3. **Lifespan Startup**: FastAPI triggers the `lifespan` manager context:
   - `init_bus()` creates tables in `event_bus/events.db`.
   - `EnginesState` instantiates `DfNetXThreatEngine`, `PredictionEngine`, and `InvestigationStudioEngine`.
   - `MLEngine` spawns the learning worker thread `"dfnetx-ml-learning-worker"`.
   - `InvestigationStudioEngine` spawns the queue worker thread.
   - `RuleReloader` observer thread starts watching the rules directory.
   - `init_subscribers()` spawns three background SQLite polling subscriber threads.
4. **Endpoint Binding**: FastAPI binds to socket interface `0.0.0.0:8000` and reports `Application startup complete`.

### Phase 4: Collectors Initialized (12s - 15s)
1. **Tail File Wait**:
   - `wazuh-collector` starts tailing `/var/ossec/logs/alerts/alerts.json`.
   - `suricata-collector` starts tailing `/var/log/suricata/eve.json`.
2. **Health Check Verify**: Containers report `service_healthy`.

### Phase 5: Browser Dashboard UI Rendering (15s+)
1. **Index Load**: Analyst accesses `http://localhost/` in their browser.
2. **API Handshake**:
   - Browser calls `GET /api/v1/dashboard/metrics` to fetch counter metrics.
   - Browser calls `GET /api/v1/dashboard/top-attackers` and `GET /api/v1/dashboard/predictions`.
3. **WS Connection Establish**: Browser opens persistent WebSocket connection to `ws://localhost/api/v1/ws/live`.
4. **UI Polling Start**: Main Overview page starts a `setInterval` loop to refresh endpoints every 10 seconds. The interface is now fully interactive.
