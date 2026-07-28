# DfNetX V10 — Object Ownership and Singletons

This document models the object ownership structures, class hierarchies, and singleton instances running in the memory space of the DfNetX FastAPI process.

---

## 1. Class Hierarchies & Contracts

### A. Threat Detection Rule Contracts
* **Base Class**: `dfnetx_core.rule_define_studio.studio.BaseRule` (abstract or inferred)
* **Concrete Rules**: Loaded dynamically from Rules Pack `.json` files and evaluated by the `DfNetXThreatEngine`.

### B. SOAR Remediation Providers
* **Contract/Abstract Class**: `dfnetx_core.response_engine.soar_engine.BaseSOARProvider` (defines `trigger_playbook` and `execute_action`)
* **Concrete Provider**: `SOAREngine` (implements the active playbook workers and logs details to `soar_audit.db`).

### C. Threat Intel Connectors
* **Contract/Abstract Class**: `dfnetx_core.connector_framework.base_connector.BaseConnector` (defines `enrich` and `ingest`)
* **Concrete Providers**:
  - `VirusTotalConnector`
  - `AbuseIPDBConnector`
  - `ShodanConnector`
  - `GeoIPConnector`
  - `CustomJsonConnector`
  - `GenericSiemConnector`

### D. AI Capabilities Layer
* **Contract/Abstract Class**: `dfnetx_core.ai_layer.provider.AIProvider` (defines `generate_text`)
* **Concrete Providers**:
  - `OpenAIProvider` (instantiates `openai.OpenAI` client)
  - `GeminiProvider` (configures `google.generativeai` client)
  - `DummyProvider` (returns pre-compiled template advice)

---

## 2. Object Ownership Hierarchy

FastAPI's main application state controls the lifespans of the core platform engines:

```
FastAPI App (app.state.engines)
│
├── EnginesState (Single runtime context container)
│   │
│   ├── DfNetXThreatEngine (Instantiated on lifespan startup)
│   │   ├── EventNormalizer (For mapping raw alerts)
│   │   ├── MLEngine (For risk scoring & classifications)
│   │   ├── MitreMapper (For TTP mappings)
│   │   └── RuleRegistry (Holds rules loaded from rules directory)
│   │
│   ├── PredictionEngine (Instantiated on lifespan startup)
│   │   └── PredictionService
│   │       ├── AttackGraph (MITRE Technique mappings)
│   │       ├── MarkovChain (Attack path calculations)
│   │       ├── NextAttackPredictor
│   │       ├── CompromisePredictor
│   │       ├── EscalationPredictor
│   │       └── PredictionStore (predictions.db manager)
│   │
│   └── InvestigationStudioEngine (Instantiated on lifespan startup)
│       ├── JobQueue (Queue instance)
│       ├── ReportStore (investigations.db manager)
│       └── CaseManager (cases table manager)
│
└── EventStore (Accesses events.db, shared across FastAPI contexts)
```

---

## 3. Singleton Instances Reference

| Singleton Name / Getter | Target Class | Lifetime Scope | Lifecycle Management | Evidence in Code | Verification Status |
|---|---|---|---|---|---|
| `get_settings()` | `Settings` | Process-wide | Cached in module scope, thread-locked | `_settings = Settings()` | **Verified by Code & Runtime** |
| `get_event_store()` | `EventStore` | Process-wide | Thread-safe, cached in `_event_store_instance` | `global _event_store_instance` | **Verified by Code & Runtime** |
| `get_correlation_engine()` | `CorrelationEngine`| Process-wide | Thread-safe, cached in `_correlation_instance` | `global _correlation_instance` | **Verified by Code & Runtime** |
| `_registry` | `NormalizerRegistry`| Import-time | Instantiated globally during normalizer import | `_registry = NormalizerRegistry()` | **Verified by Code & Runtime** |
| `soar_engine` | `SOAREngine` | Import-time | Instantiated globally in `soar_routes.py` (Race Condition) | `soar_engine = SOAREngine()` | **Verified by Code & Runtime** |
| `registry` | `ConnectorRegistry`| Import-time | Instantiated globally in `connector_routes.py` | `registry = ConnectorRegistry()` | **Verified by Code & Runtime** |

---

## 4. Object Life-Cycle Relationships

### Relationship 1: Settings Singleton Access
* **Source**: `dfnetx_core/config/settings.py` (Cached function `get_settings`)
* **Destination**: Global namespace
* **Evidence**:
  - File: `dfnetx_core/config/settings.py` Line 18-27 (standard cached getter pattern).
  - Code Verification: Verified by code analysis.
  - Runtime Verification: Verified by runtime property reading.
  - Verification Status: **VERIFIED**

### Relationship 2: EventStore Instantiation
* **Source**: `dfnetx_core/storage/event_store.py` (Getter `get_event_store`)
* **Destination**: `_event_store_instance` global variable.
* **Evidence**:
  - File: `dfnetx_core/storage/event_store.py` Line 988-994.
  - Code Verification: Verified by code.
  - Runtime Verification: Verified by test runners invoking DB functions.
  - Verification Status: **VERIFIED**
