# DfNetX — Mini-SOC Defense Platform
## Platform Analysis & Technical Reference

> **Generated:** 2026-07-24 | **Codebase:** `mini-soc-defense-platform` | **Core Engine:** DfNetX V10

---

## Table of Contents

1. [Folder Structure](#1-folder-structure)
2. [Model Accuracy](#2-model-accuracy)
3. [Engine Efficiency](#3-engine-efficiency)
4. [Streaming Data Analysis](#4-streaming-data-analysis)
5. [System State Analysis](#5-system-state-analysis)
6. [LLM Used](#6-llm-used)
7. [Knowledge Graph](#7-knowledge-graph)
8. [Why ML is Used](#8-why-ml-is-used)
9. [How ML Helps with Real-Time Data](#9-how-ml-helps-with-real-time-data)

---

## 1. Folder Structure

**Root location:** `c:\Users\15arg\mini-soc-defense-platform\`

```
mini-soc-defense-platform/
│
├── main.py                            ← FastAPI application entry point
├── requirements.txt                   ← Python dependencies
├── docker-compose.yml                 ← Multi-container orchestration
├── Dockerfile                         ← Container build definition
├── .env / .env.example                ← Environment variable config
├── API_REFERENCE.md                   ← REST API documentation
├── DEPLOYMENT.md                      ← Deployment guide
├── production_readiness_report.md     ← Production validation report
│
├── dashboard/                         ← Frontend UI (web dashboard)
├── data/                              ← Static data files
├── suricata/                          ← Suricata IDS configuration
├── validation/                        ← System validation/test scripts
│
└── dfnetx_core/                      ← 🧠 ALL intelligence lives here
    │
    ├── ai_layer/                      ← LLM integration (OpenAI / Gemini)
    │   ├── provider.py                ← AI provider factory (GPT-4o / Gemini)
    │   └── tasks.py                   ← LLM task definitions
    │
    ├── collectors/
    │   └── suricata_collector.py      ← Real-time Suricata eve.json log tailer
    │
    ├── ml_engine/                     ← 🔬 Core ML subsystem (25 files)
    │   ├── engine.py                  ← Singleton ML orchestrator
    │   ├── inference.py               ← Unified inference: risk + classify + predict
    │   ├── online_learning.py         ← Async background training thread
    │   ├── drift_detector.py          ← PSI-based feature drift monitoring
    │   ├── model_registry.py          ← SQLite-backed model version store
    │   ├── model_manager.py           ← In-memory active model manager
    │   ├── model_checkpoint.py        ← Checkpoint save/load from disk
    │   ├── feature_pipeline.py        ← 26-feature vector builder
    │   ├── feature_store.py           ← Per-IP behavioral history store
    │   ├── anomaly_detector.py        ← Welford's online statistical detector
    │   ├── threat_classifier.py       ← Online Logistic SGD classifier
    │   ├── risk_scorer.py             ← Online Ridge SGD risk scorer
    │   ├── attack_predictor.py        ← Markov-based next-stage predictor
    │   ├── evaluator.py               ← Validation metric calculator
    │   ├── trainer.py                 ← SGD training step logic
    │   ├── confidence.py              ← Confidence calibration estimator
    │   ├── explainability.py          ← Feature contribution reason builder
    │   ├── feedback.py                ← Analyst feedback receiver
    │   ├── metrics.py                 ← ML latency & throughput tracker
    │   ├── serialization.py           ← Model state serialize/deserialize
    │   ├── versioning.py              ← Schema hash versioning
    │   └── config.py                  ← Hyperparameters & MITRE taxonomy
    │
    ├── prediction_engine/             ← 🔮 Attack path forecasting
    │   ├── engine.py                  ← PredictionEngine unified wrapper
    │   ├── models/
    │   │   ├── attack_graph.py        ← MITRE ATT&CK 14-node knowledge DAG
    │   │   ├── attack_path.py         ← Per-IP kill-chain path state tracker
    │   │   ├── markov_chain.py        ← Markov transition probability model
    │   │   └── mitre_campaign_patterns.py ← Campaign pattern classifier
    │   ├── predictors/
    │   │   ├── next_attack_predictor.py   ← Next stage probability predictor
    │   │   ├── compromise_predictor.py    ← Compromise risk estimator
    │   │   └── escalation_predictor.py   ← Privilege escalation predictor
    │   ├── services/
    │   │   ├── prediction_service.py  ← Stateful orchestration service
    │   │   └── timeline_builder.py    ← 5-step forecast timeline builder
    │   ├── storage/
    │   │   └── prediction_store.py    ← SQLite-backed forecast persistence
    │   └── data/
    │       ├── mitre_technique_map.json   ← Technique ID → Stage mappings
    │       └── markov_transitions.json    ← Stage transition weights
    │
    ├── threat_engine/                 ← Rule correlation & alert scoring
    ├── enrichment/                    ← TI enrichment (VirusTotal, AbuseIPDB)
    ├── normalization/                 ← CanonicalEvent unified schema
    ├── rule_define_studio/            ← Hot-reload JSON rule watcher
    ├── event_bus/                     ← Internal pub/sub messaging
    ├── investigation_engine/          ← Case & investigation analysis
    ├── response_engine/               ← Automated response actions
    ├── case_management/               ← Case lifecycle management
    ├── connector_framework/           ← External connector integrations
    ├── reporting/                     ← Report generation
    ├── suppression/                   ← Alert suppression logic
    ├── security/                      ← Auth & access control
    ├── metrics/                       ← System metrics & observability
    ├── api/                           ← FastAPI route handlers
    ├── config/                        ← Central settings management
    └── storage/                       ← SQLite event store & timeline
```

---

## 2. Model Accuracy

### Validation Gate — How Accuracy Is Enforced

The ML system uses **threshold-gated candidate promotion**. A candidate model is only promoted to production if it passes both metrics simultaneously on a live validation cache of up to **50 recent samples**:

| Metric | Threshold | Meaning |
|--------|-----------|---------|
| **Classification Accuracy** | `≥ 0.70` (70%) | Threat category correctly predicted ≥ 70% of the time |
| **Risk RMSE** | `≤ 25.0` | Risk score deviation within 25 points of ground truth |
| **Confidence (ML offline)** | `0.70` | Safe baseline returned when ML inference fails |

```
Every labeled sample from analyst feedback
         ↓
Candidate model trained on copy (never mutates live model)
         ↓
ModelEvaluator.evaluate_model(candidate, validation_cache[last 50])
         ↓
    ┌───────────────────────────────────┐
    │ accuracy ≥ 0.70 AND rmse ≤ 25.0? │
    └───────────────────────────────────┘
          YES ↓              NO ↓
    Promote candidate    Discard candidate
    Update live model    Live model unchanged
    Save checkpoint
```

### Evaluator Metrics Computed (`evaluator.py`)

```python
accuracy = correct_classifications / total_samples
rmse     = sqrt(mean((predicted_risk - actual_risk)²))
```

Both are rounded to 4 decimal places and stored alongside every registered model version in SQLite.

### Bootstrap Model Warning

> ⚠️ **The initial bootstrap model registers `accuracy=1.0, risk_rmse=0.0` as placeholder values.**
> These are NOT real accuracy numbers — they are only set so the registry is not empty on first start.
> Real accuracy emerges after analyst resolve actions populate the labeled training queue.

### ML Hyperparameters (`config.py`)

| Parameter | Value | Effect |
|-----------|-------|--------|
| `LEARNING_RATE_CLASSIFIER` | `0.05` | SGD step size for threat classifier |
| `LEARNING_RATE_RISK` | `0.02` | SGD step size for risk scorer |
| `L2_REG_RISK` | `0.1` | Ridge regularization — prevents overfitting |
| `DRIFT_PSI_THRESHOLD` | `0.2` | Drift alert trigger threshold |
| `DRIFT_Z_THRESHOLD` | `3.0` | Z-score outlier threshold |

---

## 3. Engine Efficiency

### Inference Engine (`inference.py`)

| Feature | Detail |
|---------|--------|
| **Latency tracking** | `time.perf_counter()` before/after every call → stored in `MLMetricsTracker` |
| **Fallback guarantee** | On any exception: safe baseline returned instantly (never crashes the pipeline) |
| **Feature vector** | Fixed 26-dimensional `float32` numpy array — extremely fast dot products |
| **Drift check** | Sliding window PSI computed every 100 samples (non-blocking) |

**Fallback baseline values (when ML engine fails):**
```
threat_category:    "unknown"
risk_score:         30.0
confidence:         0.70
predicted_next:     "Unknown"
reason:             "Fallback: Default scoring. ML Engine Offline."
```

### Online Learning Worker (`online_learning.py`)

| Property | Value |
|----------|-------|
| Thread type | `daemon=True` background thread |
| Thread name | `dfnetx-ml-learning-worker` |
| Queue size | `5,000` labeled samples (back-pressure cap) |
| Poll interval | `2.0 seconds` timeout on idle queue |
| Training model | Copy-on-write — live model is NEVER mutated during training |
| Validation cache | Rolling last 50 labeled samples |

### Rule Hot-Reload (`hot_reload.py`)

| Feature | Detail |
|---------|--------|
| Library | `watchdog` filesystem observer |
| Debounce | **1-second** — absorbs rapid multi-event file-change bursts |
| Trigger filter | Only `.json` files; directories and others ignored |
| On trigger | Calls `threat_engine.reload_rules()` — zero downtime, no restart needed |

### ML Engine Singleton Pattern (`engine.py`)

The `MLEngine` class uses `__new__` to enforce a single instance for the entire process:
```python
class MLEngine:
    _instance = None
    def __new__(cls, *args, **kwargs):
        if not cls._instance:
            cls._instance = super().__new__(cls, *args, **kwargs)
        return cls._instance
```
This ensures only one training thread, one feature store, and one active model exist at all times.

---

## 4. Streaming Data Analysis

### Data Source

**Suricata IDS** writes real-time network events to `eve.json` (EVE — Extensible Event Format).

**Log path resolution order:**
1. `SURICATA_EVE_PATH` environment variable
2. `SURICATA_LOG` environment variable
3. Default: `/var/log/suricata/eve.json`

### Streaming Pipeline (`suricata_collector.py`)

```
Suricata inspects network traffic in real time
            ↓
Writes events as JSON lines to eve.json
            ↓
follow_log() tails the file:
  - Tracks byte offset (last_size)
  - Tracks inode for log rotation detection
  - Reads only new lines since last position
            ↓
Each line → json.loads() → _build_payload()
  - Maps severity numbers to labels
  - Extracts src_ip, dest_ip, protocol
  - Passes full raw event through
            ↓
HTTP POST → /api/v1/threat/events/ingest
  (with exponential backoff on failure)
            ↓
DfNetX Threat Engine processes the event
```

### Key Streaming Mechanisms

| Mechanism | Implementation |
|-----------|---------------|
| **Inode tracking** | `os.stat().st_ino` — detects log rotation, resets offset to 0 |
| **Byte-offset seeking** | `f.seek(last_size)` — reads only new data, no re-processing |
| **Readiness wait** | Polls `/api/v1/admin/health` before starting — no data lost on startup |
| **Exponential backoff** | `backoff[0] = min(backoff[0] + 2, 60)` seconds on HTTP failure |
| **Universal event forwarding** | All Suricata event types forwarded (alert, dns, http, tls, flow, anomaly, etc.) |
| **Half-second idle poll** | `time.sleep(0.5)` when no new lines — prevents busy-wait CPU burn |

### Severity Normalization

| Suricata Severity Number | DfNetX Label |
|--------------------------|---------------|
| `1` | `critical` |
| `2` | `high` |
| `3` | `medium` |
| `4+` | `low` |
| `anomaly` type | `medium` |
| All others | `informational` |

### Feature Extraction from Streaming Events (`feature_pipeline.py`)

Each incoming event is converted to a **26-dimensional feature vector**:

| # | Feature Name | Source | Normalization |
|---|-------------|--------|---------------|
| 1 | `severity_score` | Alert severity | Map: critical=1.0, high=0.8, medium=0.5, low=0.2 |
| 2 | `is_tcp` | Protocol field | Binary 0/1 |
| 3 | `is_udp` | Protocol field | Binary 0/1 |
| 4 | `is_icmp` | Protocol field | Binary 0/1 |
| 5 | `is_http` | Protocol field | Binary 0/1 |
| 6 | `src_port_normalized` | Source port | Divide by 65535 |
| 7 | `dst_port_normalized` | Destination port | Divide by 65535 |
| 8 | `asset_criticality` | Enrichment metadata | Float 0.0–1.0 |
| 9 | `historical_alerts` | FeatureStore per-IP | Count / 100 |
| 10 | `average_historical_risk` | FeatureStore per-IP | Average / 100 |
| 11 | `reputation_score` | VirusTotal + AbuseIPDB | max(positives/10, score/100) |
| 12–26 | `tactic_{name}` × 15 | MITRE tactic observed | One-hot binary encoding |

---

## 5. System State Analysis

### Global State Components

| Component | Where Stored | Persistence |
|-----------|-------------|-------------|
| Active ML model weights | `ModelManager` (in-memory) | SQLite checkpoint on disk |
| Model version history | `ModelRegistry` → `registry.db` | Permanent SQLite |
| Per-IP behavioral history | `FeatureStore` → JSON/SQLite | Across sessions |
| Training sample queue | `queue.Queue(maxsize=5000)` | In-memory only |
| Drift detection window | `DriftDetector.history` list (1000 samples) | In-memory only |
| Active attack paths | `PredictionService._paths` dict (per-IP) | In-memory only |
| Forecasts | `PredictionStore` → SQLite | Permanent |
| Timeline events | `EventStore` → SQLite | Permanent |

### Boot Sequence

```
1. FastAPI app starts (main.py)
2. MLEngine singleton initialized
   ├── ModelRegistry queried for active model
   ├── [If empty] Bootstrap v1.0.0 model (26 features, Logistic+Ridge SGD)
   ├── Start OnlineLearningWorker daemon thread
   └── Load MLInferenceEngine with active model
3. PredictionEngine initialized
   ├── Load AttackGraph (MITRE 14-stage DAG from JSON)
   ├── Load MarkovChain transition weights
   └── Initialize per-predictor instances
4. Rule hot-reload watcher started (watchdog)
5. Suricata collector starts (separate process)
   └── Waits for health endpoint → begins tailing eve.json
```

### State Transition Per Incident

```
Incoming alert (from Suricata or any collector)
          ↓
Threat Engine: rule matching → correlated incident dict
          ↓
ML Engine: process_incident(incident)
  ├── FeatureStore.get_entity_features(source_ip)   ← load IP history
  ├── FeaturePipeline.extract_features(event, history)
  ├── DriftDetector.add_sample(x_vec)               ← update sliding window
  ├── ThreatClassifier.predict(x_vec)               ← category + probability
  ├── RiskScorer.predict(x_vec)                     ← 0-100 risk score
  ├── AttackPredictor.predict_next_stage(stage)     ← Markov next stage
  ├── ConfidenceEstimator.estimate(class_prob, alert_count)
  ├── ExplainabilityEngine.explain_risk(x_vec, weights) ← reason string
  ├── FeatureStore.save_entity_features(source_ip, updated_history)
  └── Return enriched incident with ml_predictions{}
          ↓
Prediction Engine: ingest_alert(alert)
  ├── AttackPath.update(alert)                      ← append to kill-chain path
  ├── NextAttackPredictor.predict(path)             ← next stage + technique
  ├── CompromisePredictor.predict(path, hostname)   ← compromise risk level
  ├── EscalationPredictor.predict(path)             ← escalation likelihood
  ├── MitreCampaignClassifier.classify(stages)      ← campaign type
  ├── ForecastTimelineBuilder.build(stage, steps=5) ← 5-step future timeline
  ├── Profile + Campaign Memory adjustments         ← context-aware tuning
  └── PredictionStore.save(forecast)                ← persist to SQLite
```

### Per-IP State Tracked in FeatureStore

Each source IP accumulates:
- `historical_alert_count` — total alerts ever seen from this IP
- `last_risk_score` — most recent ML risk score
- `average_risk_score` — exponential moving average (`0.9 × old + 0.1 × new`)
- `seen_tactics` — list of all unique MITRE tactics observed
- `last_seen` — UTC timestamp of last activity

---

## 6. LLM Used

### Provider Architecture (`ai_layer/provider.py`)

The platform supports **two LLM backends** selected automatically at runtime based on available API keys:

| Priority | Provider | Model | Config Key |
|----------|----------|-------|------------|
| **1st choice** | **OpenAI** | **`gpt-4o`** | `OPENAI_API_KEY` |
| **2nd choice** | **Google Gemini** | **`gemini-1.5-flash`** | `GEMINI_API_KEY` |
| **Fallback** | DummyProvider | _(none — returns static message)_ | _(no key found)_ |

### Selection Logic

```python
def get_ai_provider() -> AIProvider:
    settings = get_settings()
    if settings.OPENAI_API_KEY:
        return OpenAIProvider(settings.OPENAI_API_KEY)   # GPT-4o
    elif settings.GEMINI_API_KEY:
        return GeminiProvider(settings.GEMINI_API_KEY)   # gemini-1.5-flash
    return DummyProvider()                                # No AI key
```

### Configuration Details

| Setting | OpenAI | Gemini |
|---------|--------|--------|
| Model | `gpt-4o` | `gemini-1.5-flash` |
| Temperature | `0.3` (low — deterministic) | Default |
| System prompt | Supported (separate message) | Prepended to prompt string |
| Timeout | `10s` (implicit client) | Library default |

> **Temperature `0.3`** is intentionally low for security analysis — the LLM gives consistent, factual responses rather than creative ones.

### What the LLM Is Used For

The LLM is used exclusively for **narrative and investigation tasks** — it does NOT drive core threat detection:

- Generating human-readable investigation summaries
- Explaining enrichment data (VirusTotal/AbuseIPDB results)
- Producing natural-language incident reports
- Answering analyst queries in the investigation engine
- Summarizing attack campaign context

> **Core threat detection** (risk scoring, threat classification, next-stage prediction) is handled purely by the lightweight online ML models — no LLM latency in the critical path.

---

## 7. Knowledge Graph Used

### MITRE ATT&CK Directed Graph (`attack_graph.py`)

The platform embeds a **static 14-node Directed Acyclic Graph (DAG)** representing the full MITRE ATT&CK kill chain. This is the knowledge graph at the heart of all attack forecasting.

**Backed by two JSON data files:**

| File | Contents |
|------|----------|
| `prediction_engine/data/mitre_technique_map.json` | Technique ID → `{ stage, name }` mappings |
| `prediction_engine/data/markov_transitions.json` | Stage → `{ next_stage: base_weight }` transition weights |

### The 14 Kill-Chain Nodes (in order)

| Depth | Stage | Representative Technique |
|-------|-------|--------------------------|
| 1 | Reconnaissance | T1046 (Network Scan) |
| 2 | Resource Development | T1587 (Develop Capabilities) |
| 3 | Initial Access | T1566 (Phishing) |
| 4 | Execution | T1059 (Command-Line Interface) |
| 5 | Persistence | T1547 (Boot Autostart) |
| 6 | Privilege Escalation | T1068 (Exploit Vulnerability) |
| 7 | Defense Evasion | T1055 (Process Injection) |
| 8 | Credential Access | T1110 (Brute Force) |
| 9 | Discovery | T1082 (System Info Discovery) |
| 10 | Lateral Movement | T1021 (Remote Services) |
| 11 | Collection | T1074 (Data Staging) |
| 12 | Command & Control | T1071 (App Layer Protocol) |
| 13 | Exfiltration | T1041 (Exfil over C2) |
| 14 | Impact | T1486 (Data Encrypted/Ransomware) |

### Markov Chain Layer (`markov_chain.py`)

Built on top of the attack graph, the **Markov Chain** models probabilistic stage transitions:

```
Current Stage (observed from live alert)
         ↓
AttackGraph.get_next_stages(current_stage)
→ Returns {next_stage: base_weight} dict
         ↓
MarkovChain normalizes weights → probabilities
         ↓
Top-N next stages with probability scores
```

**Profile-aware adjustment** (`prediction_service.py`):
- If attacker profile `highest_risk ≥ 80` → next attack `confidence +10`
- If attacker `total_alerts > 10` → transition `probability +5`

### What the Knowledge Graph Enables

| Capability | How |
|------------|-----|
| Technique lookup | `T1046 → "Discovery"` stage via JSON map |
| Next stage prediction | Markov transition weights from JSON |
| Kill-chain depth scoring | Stage index 1–14 used in risk calculations |
| 5-step forecast timeline | `ForecastTimelineBuilder` walks the graph 5 steps ahead |
| Campaign classification | `MitreCampaignClassifier` matches observed stage sets to known patterns |

---

## 8. Why ML Is Used

### Limitations of Pure Rule-Based Detection

| Rule System Limitation | How ML Overcomes It |
|------------------------|---------------------|
| Rules require manual authoring for every threat type | ML generalizes from labeled examples automatically |
| Rules produce binary yes/no — no priority ranking | ML produces a **continuous 0–100 risk score** |
| Rules cannot learn from analyst corrections | Online SGD retrains incrementally on every analyst feedback label |
| Rules cannot detect behavioral drift over time | `DriftDetector` uses PSI to catch when network patterns shift |
| Rules have no memory of past attacker behavior | `FeatureStore` maintains per-IP behavioral fingerprints indefinitely |
| Rules can't express confidence levels | `ConfidenceEstimator` calibrates certainty based on evidence count |
| Rules can't explain their reasoning | `ExplainabilityEngine` produces feature-contribution reason strings |

### The Three Online ML Algorithms Running Simultaneously

| Algorithm | Class | Type | Trains On | Predicts |
|-----------|-------|------|-----------|---------|
| Threat Classifier | `OnlineThreatClassifier` | Online Logistic Regression (SGD) | Analyst-labeled categories | Threat category (8 classes) |
| Risk Scorer | `OnlineRiskScorer` | Online Ridge Regression (SGD) | Analyst-labeled risk values | 0–100 continuous risk score |
| Anomaly Detector | `OnlineAnomalyDetector` | Welford's Online Statistics | Every event seen (unsupervised) | Z-score & rarity anomaly flags |

### Why Online (Streaming) ML — Not Batch

Traditional ML requires:
1. Collect data → 2. Train offline → 3. Deploy → 4. Wait for new threats → back to 1

**Problems with batch ML in a SOC:**
- New attack patterns appear between training cycles → model misses them
- Retraining is expensive and requires downtime
- Network behavior drift makes old models stale

**Online ML solution:**
- Models update continuously in the background thread
- Every analyst-confirmed alert immediately improves the model
- No downtime, no retraining pipeline, no data warehouse needed

---

## 9. How ML Helps with Real-Time Data

### End-to-End Real-Time ML Pipeline

```
┌─────────────────────────────────────────────────────────────────────────┐
│                         REAL-TIME DATA FLOW                             │
│                                                                         │
│  Network Traffic                                                        │
│       ↓                                                                 │
│  Suricata IDS                                                           │
│       ↓ (eve.json, line by line)                                        │
│  Suricata Collector (tails file, byte-offset seek)                      │
│       ↓ (HTTP POST with backoff)                                        │
│  /api/v1/threat/events/ingest                                           │
│       ↓                                                                 │
│  Threat Engine (rule matching + correlation)                            │
│       ↓                                                                 │
│  ┌──────────────────────────────────────────────────────────────────┐  │
│  │                       ML ENGINE                                  │  │
│  │                                                                  │  │
│  │  1. Feature Extraction (26-dim float32 vector)                   │  │
│  │     • severity, protocol, ports, asset criticality               │  │
│  │     • per-IP history (alert count, avg risk, tactics)            │  │
│  │     • TI reputation (VirusTotal + AbuseIPDB)                     │  │
│  │     • MITRE tactic one-hot encoding (15 dims)                    │  │
│  │                     ↓                                            │  │
│  │  2. Drift Detection (PSI sliding window, n=1000)                 │  │
│  │     • PSI > 0.2 on any feature → ml_drift alert stored           │  │
│  │                     ↓                                            │  │
│  │  3. Threat Classification (Online Logistic SGD)                  │  │
│  │     → 8-class threat category + probability                      │  │
│  │                     ↓                                            │  │
│  │  4. Risk Scoring (Online Ridge SGD)                              │  │
│  │     → Continuous 0–100 risk score                                │  │
│  │                     ↓                                            │  │
│  │  5. Next Stage Prediction (Markov + MITRE Knowledge Graph)       │  │
│  │     → Most probable next kill-chain stage + probability          │  │
│  │                     ↓                                            │  │
│  │  6. Confidence Estimation + Explainability                       │  │
│  │     → Calibrated % confidence                                    │  │
│  │     → Human-readable reason string (top feature contributors)    │  │
│  │                     ↓                                            │  │
│  │  7. FeatureStore Update (per-IP memory persisted)                │  │
│  └──────────────────────────────────────────────────────────────────┘  │
│       ↓                                                                 │
│  ┌──────────────────────────────────────────────────────────────────┐  │
│  │                    PREDICTION ENGINE                             │  │
│  │                                                                  │  │
│  │  • NextAttackPredictor  → next stage + technique ID              │  │
│  │  • CompromisePredictor  → host compromise risk level             │  │
│  │  • EscalationPredictor  → privilege escalation likelihood        │  │
│  │  • CampaignClassifier   → APT/ransomware/insider threat pattern  │  │
│  │  • TimelineBuilder      → 5-step future attack path forecast     │  │
│  └──────────────────────────────────────────────────────────────────┘  │
│       ↓                                                                 │
│  Analyst Dashboard (real-time risk scores, forecasts, reasons)          │
│       ↓ (analyst resolves alert)                                        │
│  ┌──────────────────────────────────────────────────────────────────┐  │
│  │               BACKGROUND LEARNING LOOP                          │  │
│  │  Labeled sample → queue (max 5000)                              │  │
│  │  → Copy active model → train one step                           │  │
│  │  → Evaluate on validation cache (last 50)                       │  │
│  │  → Promote if accuracy ≥ 70% AND rmse ≤ 25                      │  │
│  │  → Checkpoint saved to disk                                     │  │
│  └──────────────────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────────────┘
```

### Concrete Real-Time Benefits

| Benefit | Technical Mechanism |
|---------|---------------------|
| **Every alert scored in <1ms** | Linear dot-product on 26-dim float32 — no network call, no DB lookup for inference |
| **Repeat attacker recognized** | FeatureStore exponential moving average risk; `historical_alerts` feature |
| **New zero-day attack still scored** | Fallback baseline (risk=30) — system never returns an error to analysts |
| **Model adapts to new attack types** | Online SGD — analyst confirmation immediately queues a training step |
| **No stale model degradation** | PSI drift detector fires if feature distributions shift; triggers `ml_drift` timeline event |
| **Analyst-explainable decisions** | ExplainabilityEngine ranks which of 26 features drove the risk score highest |
| **Attack trajectory predicted** | MITRE Markov graph: `Discovery` → predicts `Lateral Movement` with probability score |
| **Campaign type identified** | Pattern matching of observed stages against known APT/ransomware kill chains |

---

*Document auto-generated from codebase analysis of `mini-soc-defense-platform` (DfNetX V10)*
*Key files: `ml_engine/engine.py`, `ml_engine/inference.py`, `ml_engine/online_learning.py`, `ml_engine/drift_detector.py`, `ml_engine/feature_pipeline.py`, `prediction_engine/models/attack_graph.py`, `prediction_engine/services/prediction_service.py`, `collectors/suricata_collector.py`, `ai_layer/provider.py`*
