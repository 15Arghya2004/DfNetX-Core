# DfNetX V10 — System Map

This document provides a comprehensive mapping of the directory structure, packages, services, containers, APIs, WebSockets, schedulers, collectors, databases, and configuration assets within the DfNetX platform.

---

## 1. Directory Structure Mapping

```
mini-soc-defense-platform/
│
├── main.py                            ← FastAPI application entry point
├── requirements.txt                   ← Python dependencies
├── docker-compose.yml                 ← Multi-container orchestration
├── Dockerfile                         ← Container build definition
├── .env / .env.example                ← Environment variable configuration
├── API_REFERENCE.md                   ← REST API documentation
├── DEPLOYMENT.md                      ← Deployment guide
├── production_readiness_report.md     ← Production validation report
├── PLATFORM_ANALYSIS.md               ← Platform design analysis
│
├── dashboard/                         ← Nginx Dashboard Frontend
│   ├── index.html                     ← Main HTML UI (contains all CSS/JS blocks)
│   ├── nginx.conf                     ← Reverse-proxy reverse routes config
│   └── js/
│       └── dashboard.js               ← Empty file (all JS is inline in index.html)
│
├── suricata/                          ← Suricata IDS rules and yaml configurations
│   ├── suricata.yaml                  ← Sniffer setup yaml config
│   ├── rules/
│   │   ├── 01_local.rules             ← Local test detection signatures
│   │   ├── 02_web.rules               ← HTTP vulnerability rules
│   │   ├── 03_recon.rules             ← Nmap / port scanning signatures
│   │   ├── 04_exploit.rules           ← RCE / injection attack signatures
│   │   ├── 05_malware.rules           ← Malware payload signatures
│   │   ├── 06_bruteforce.rules        ← SSH/FTP credential stuffing signatures
│   │   ├── 07_dns.rules               ← DNS tunneling signatures
│   │   ├── 08_tls.rules               ← SSL/TLS handshake rules
│   │   ├── 09_protocol.rules          ← Unusual protocol usage rules
│   │   └── 10_c2.rules                ← Command & Control beacons signatures
│   └── validators.py                  ← Suricata rules syntax validator
│
├── validation/                        ← System validation / test scripts
│   ├── test_asset_context.py          ← Test asset-risk profiling
│   ├── test_correlation_persist.py    ← Test correlation chain DB reload
│   ├── test_e2e_pipeline.py           ← Test log -> normalization -> alert ingest
│   ├── test_engineering_audit.py      ← Test queue backpressure / worker crash / DLQ
│   ├── test_queue_retry.py            ← Test message visibility / retry logic
│   ├── test_dfnetx_v7.py             ← Live endpoints test validation suite
│   ├── test_dfnetx_v8.py             ← In-line core integration test suite
│   └── test_soar_engine.py            ← Test soar playbook queueing and audit logs
│
└── dfnetx_core/                      ← Backend Core
    ├── ai_layer/
    │   ├── provider.py                ← AI provider factory (GPT-4o / Gemini-1.5-flash / Dummy)
    │   └── tasks.py                   ← Executive summary & report text generator
    ├── api/
    │   ├── admin_routes.py            ← Platform health, token generation
    │   ├── connector_routes.py        ← External feeds and enrichment
    │   ├── dashboard_routes.py        ← Primary dashboard data endpoints
    │   ├── incident_routes.py         ← Incident assign / close / export APIs
    │   ├── investigation_routes.py    ← Background investigation manual triggers
    │   ├── prediction_routes.py       ← Attack forecasting history and path APIs
    │   ├── rule_routes.py             ← Rule studio CRUD and test endpoints
    │   ├── soar_routes.py             ← Remediator logs and trigger APIs
    │   ├── suppression_routes.py      ← Suppress list CRUD endpoints
    │   ├── threat_routes.py           ← Stream ingestion routes
    │   └── ws_routes.py               ← WebSocket `/ws/live` broadcaster
    ├── collectors/
    │   ├── suricata_collector.py      ← tails eve.json -> forwards alerts
    │   └── wazuh_collector.py         ← tails alerts.json -> deduplicates -> forwards alerts
    ├── config/
    │   └── settings.py                ← Central environment variables config
    ├── connector_framework/
    │   ├── base_connector.py          ← Connector abstract class
    │   ├── registry.py                ← Dynamic modules loader & manager
    │   └── connectors/                ← Enrichment connectors ( AbuseIPDB, GeoIP, Shodan, VirusTotal, etc.)
    ├── enrichment/
    │   ├── mitre_mapper.py            ← maps rule techniques
    │   └── threat_intel.py            ← enriches indicators
    ├── event_bus/
    │   ├── bus.py                     ← SQLite pub/sub bus implementation
    │   ├── queue.py                   ← Queue message broker
    │   ├── worker.py                  ← Consumer loop handling DLQ & retries
    │   └── subscribers.py             ← Pub/sub event wires and subscriptions
    ├── investigation_engine/
    │   ├── reporting/                 ← PDF / JSON report builder
    │   ├── storage/                   ← sqlite report manager
    │   └── queue/                     ← background job scheduler & worker
    ├── metrics/
    │   └── metrics_collector.py       ← latency & count trackers
    ├── ml_engine/
    │   ├── engine.py                  ← MLEngine orchestrator
    │   ├── inference.py               ← RiskScorer & ThreatClassifier predict
    │   ├── online_learning.py         ← Background training thread
    │   ├── feature_pipeline.py        ← extracts 26 feature vectors
    │   └── model_registry.py          ← registry database manager
    ├── normalization/
    │   ├── normalizer.py              ← Normalization plugin router
    │   ├── plugins.py                 ← Normalizers for Wazuh, Suricata, Sysmon, Zeek
    │   └── schema.py                  ← CanonicalEvent pydantic model definition
    ├── prediction_engine/
    │   ├── engine.py                  ← PredictionEngine wrapper
    │   ├── models/
    │   │   ├── attack_graph.py        ← MITRE DAG knowledge graph
    │   │   ├── attack_path.py         ← Attack path registry
    │   │   ├── markov_chain.py        ← Markov transition probability
    │   │   └── mitre_campaign_patterns.py ← Campaign classifier
    │   ├── services/
    │   │   └── prediction_service.py  ← Orchestrates path & predictions
    │   └── data/
    │       ├── mitre_technique_map.json   ← Tech ID to stage map
    │       └── markov_transitions.json    ← Transition weights
    ├── response_engine/
    │   ├── soar.py                    ← legacy mapping
    │   └── soar_engine.py             ← Playbooks worker and log audit
    ├── rule_define_studio/
    │   ├── default_pack.py            ← default rules pack compiler
    │   ├── hot_reload.py              ← filesystem watcher and trigger
    │   └── studio.py                  ← Custom rules database CRUD
    ├── storage/
    │   └── event_store.py             ← Central database helper (events.db)
    └── suppression/
        └── suppression_engine.py      ← checks IP, rule and window blocks
```

---

## 2. Docker Containers Mapping

The following 8 service containers are orchestratable via the root [docker-compose.yml](file:///c:/Users/15arg/mini-soc-defense-platform/docker-compose.yml):

| Service Name | Container Name | Base Image | Purpose | Network | Mapped Ports | Mapped Volumes |
|---|---|---|---|---|---|---|
| **dvwa-db** | `dfnetx-dvwa-db` | `mysql:5.7` | Private database for DVWA | `dvwa-net` | None | `dvwa-db-data` |
| **dvwa** | `dfnetx-dvwa` | `ghcr.io/digininja/dvwa:latest` | Vulnerable attack target application | `dvwa-net` | `8080:80` | None |
| **suricata** | `dfnetx-suricata` | `jasonish/suricata:latest` | Sniffs target DVWA traffic | `service:dvwa` | None | `suricata-logs`, custom configurations |
| **wazuh-manager** | `dfnetx-wazuh` | `wazuh/wazuh-manager:4.7.5` | Aggregates endpoint agent data | `dfnetx-net` | `1514/udp`, `1515`, `514/udp`, `55000` | `wazuh-logs`, `wazuh-data`, `wazuh-etc` |
| **dfnetx-core** | `dfnetx-core` | Build from root (Python) | Host FastAPI main application | `dfnetx-net` | `8000:8000` | `dfnetx-data`, mounts source directory |
| **suricata-collector** | `dfnetx-suricata-collector` | Build from root (Python) | Collector forwarding Suricata logs | `dfnetx-net` | None | `suricata-logs` (Read-Only) |
| **wazuh-collector** | `dfnetx-wazuh-collector` | Build from root (Python) | Collector forwarding Wazuh logs | `dfnetx-net` | None | `wazuh-logs` (Read-Only) |
| **dashboard** | `dfnetx-dashboard` | `nginx:alpine` | Nginx serving frontend UI | `dfnetx-net` | `80:80` | `./dashboard` assets, config |

---

## 3. Database Mapping

All databases in the platform utilize SQLite to reduce external database engine dependencies. The list of persistent files (located inside `DATA_DIR` on disk, typically `/data/` inside containers) is:

| Database File | Class / Engine Name | Path Schema | Core Tables | Mapped Purpose |
|---|---|---|---|---|
| **events.db** | `EventStore` | `/data/events/events.db` | `raw_events`, `alerts`, `iocs`, `mitre`, `timeline`, `prediction`, `investigation`, `incidents`, `assets`, `users`, `invalid_events`, `normalized_events`, `threat_detections`, `correlation_chains`, `collector_health`, `audit_logs`, `dlq_events` | Primary data source for the frontend dashboard widgets. |
| **event_bus/events.db** | `EventPublisher` / `EventSubscriber` | `/data/event_bus/events.db` | `events` | Temporary buffer/message broker for the internal event queue. |
| **predictions.db** | `PredictionStore` | `/data/predictions/predictions.db` | `predictions` | Store for composite campaign and compromise forecasts generated by the Prediction Engine. |
| **investigations.db** | `ReportStore` / `CaseStore` | `/data/investigations/investigations.db` | `reports`, `cases` | Contains details of completed automated investigation reports and caseworker ticket metadata. |
| **soar_audit.db** | `SOAREngine` | `/data/investigations/soar_audit.db` | `soar_actions` | Holds records of triggered remediation actions (e.g. block IP, isolate host). |
| **registry.db** | `ModelRegistry` | `/data/ml_engine/registry.db` | `model_registry`, `model_evaluation_runs`, `model_approvals` | Contains registry metadata for active and candidate ML model weight files. |

---

## 4. Configuration Mapping

Configuration values are sourced from:
1. **.env file**: Local environment variables (API keys, ports, active routes, auth settings). Mapped inside the container.
2. **settings.py**: FastAPIs centralized `Settings` class that parses the environment and resolves Docker Secrets paths (located at `/run/secrets/`).
3. **suricata.yaml**: Tells Suricata which network interfaces to capture (`eth0` inside DVWA namespace) and where to write JSON output (`/var/log/suricata/eve.json`).
4. **nginx.conf**: Mapped inside Nginx to proxy API calls (`/api/v1/` and `/ws/`) to the backend container (`http://dfnetx-core:8000`).
5. **mitre_technique_map.json / markov_transitions.json**: Maps MITRE technique IDs to attack stages and contains stage transition probability weights.
6. **playbooks.json**: Contains remediation steps used by the automated investigation report builder.
7. **assets.yaml**: Static mapping of network assets used by the threat scoring calculator.
