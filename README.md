# DfNetX Command Center

### Turning Security Events into Actionable Intelligence

DfNetX Command Center is a next-generation Mini Security Operations Center (SOC) platform designed to simulate the complete cyber defense lifecycle.

## Installation

### Local development

1. Create and activate a Python 3.14 virtual environment.
2. Install core runtime dependencies:
   ```bash
   python -m pip install -r requirements.txt
   ```
3. If you need optional AI connectors, install:
   ```bash
   python -m pip install -r requirements-optional.txt
   ```
4. Copy `.env.example` to `.env` and set the required secrets for `DFNETX_API_KEY` and `JWT_SECRET_KEY`.
5. Start the app:
   ```bash
   uvicorn main:app --host 0.0.0.0 --port 8000
   ```

### Docker

1. Build and start the service:
   ```bash
   docker-compose up -d --build
   ```
2. Verify the core health endpoint:
   ```bash
   curl http://localhost:8000/api/v1/admin/health
   ```

## Architecture

Kali Linux (Attacker)
↓
DVWA (Target)
↓
Suricata IDS
↓
Wazuh SIEM
↓
Keycloak IAM
↓
Shuffle SOAR
↓
DfNetX Command Center Dashboard

## Features

- Attack Simulation using Kali Linux
- Intrusion Detection with Suricata
- Security Monitoring via Wazuh
- Identity & Access Management with Keycloak
- Automated Response using Shuffle
- Threat Scoring Engine
- Attack Timeline Replay
- Executive Risk Dashboard
- SOC Analyst View



## Author

Arghya Mahajan
B.Tech Cybersecurity | SRMIST Chennai
