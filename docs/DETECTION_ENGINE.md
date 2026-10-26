# Detection engine: stateful rules (thresholds, windows, aggregation)

This page describes how DfNetX (`dfnetx_core`) evaluates detection rules after the C2/C2b fixes on branch `fix-c2` (base `398b671`). It covers the rule syntax, the state the engine keeps, its memory bounds, restart behaviour, the default rule pack, measurements and known limitations.

- **[V]** means verified on this branch, by a test, a run, or reading the code.
- **[A]** means an assumption or an unverified external claim.

> **Synthetic results on this page are NOT evaluation evidence.** The synthetic generator, the scenarios and the rule thresholds were all written by the same author, so the numbers are circular. They are regression and sanity checks only. Do not cite them in a paper. Section 9 describes what a real evaluation needs.

---

## 1. What was wrong

| ID | Defect at `398b671` | Fix |
|---|---|---|
| C2 | `ThresholdEngine` was wired in, but the executor only used it for rules with `mode: "correlation"`. No rule set that, and none declared `thresholds`. So every rule fired once per matching event. Rules 01, 02, 04 and 19 also matched every `alert`/`wazuh_alert` event. | A rule that declares `thresholds` is now stateful. The default rules were rewritten as stateful rules (§6). |
| C2b | If a condition block had both `all` and `any`, it returned as soon as `all` held, and `any` was never checked. As a result, every Suricata `http` event fired rules 22 and 24, every `fileinfo` event fired rule 28, and every Wazuh alert fired rule 26. | `all`, `any` and the new `none` block are combined with AND, in both `RDFExecutor` and `EventMatcher`. |
| — | Latent defects in `ThresholdEngine`: wall-clock windows, full events kept in state, a fixed 300 s TTL, no lock, re-alerting every N events, missing group keys pooled into a single `"unknown"` key, and a hot reload that flushed all state. | Rewritten (§3, §4). |
| — | There were two sources of default rules, both labelled `"version": "1"`, and their content had diverged. | `default_pack.py` is now the only source (§6.1). |

Reproduction: `scripts/c2_eval/repro_c2.py` sends one benign event per case through the full pipeline (`results/repro_before.txt`, `results/repro_after.txt`) **[V]**.

- **Before:** all 10 benign cases alert. The "Suricata POLICY alert" and "Wazuh PAM" cases fire 5 rules each.
- **After:** 0 alerts, except the POLICY alert, which still fires once through the pass-through rule 23. That rule is now de-duplicated.

## 2. Evaluation path

The worker calls `DfNetXThreatEngine.process_scef_event`. That method runs normalization, storage, TI enrichment, and then `RDFExecutor.execute_rule` for each rule:

1. **Conditions.** The rule's conditions are evaluated on the single event. If they don't match, nothing else happens.
2. **Single-event rules.** A rule with no `thresholds` alerts on every match. This behaviour is unchanged.
3. **Stateful rules.** If the rule has `thresholds`, the executor builds a group key from the `group_by` fields. `ThresholdEngine.process_event` then updates the state for that key and decides whether the rule fires.
4. **Alerting.** Only a fire produces an alert. That alert then goes through the existing steps: ML scoring, suppression, SOAR dispatch, storage. For stateful rules, `alert["_trace"]["aggregation"]` explains the fire (`aggregation`, `metric`, `window_s`, `group_key`, `matched_events`, `suppressed_since_last_alert`).

Mode inference:

- `mode` defaults to `correlation` when `thresholds` (or `correlation.threshold`) is present **[V]** (`test_thresholds_without_mode_are_stateful`).
- **Compatibility note:** a custom rule that declared `thresholds` without `mode` used to have those thresholds silently ignored. They now take effect.

## 3. Rule syntax

### 3.1 Conditions

```jsonc
"conditions": {
  "all":  [ ... ],   // every item must hold
  "any":  [ ... ],   // at least one item must hold
  "none": [ ... ]    // no item may hold (exclusions / allow-lists)
}
```

- All three keys are optional, and the ones present are combined with AND.
- Items can be nested blocks.
- **Compatibility note:** this fix changes the meaning of every rule that combines `all` and `any`. Custom rules under `/data/custom-rules/active` should be reviewed.

### 3.2 Thresholds

```jsonc
"thresholds": {
  "count": 5,                        // required: events | distinct values | sum to reach
  "time_window_seconds": 300,        // required, 1..86400
  "aggregation": "count",            // count | distinct_count | sum | periodicity
  "unique_values_for": "destination.port",  // distinct_count field (legacy key, implies distinct_count)
  "sum_field": "network.bytes_out",  // sum field
  "group_by": ["source.ip", "destination.ip"],  // state key; overrides correlation.group_by
  "suppress_seconds": 900,           // per-key cooldown after an alert (default = window)
  "max_entries_per_key": 512,        // raised to `count` if lower; hard max 10000
  "time_basis": "event",             // event (default) | processing
  "periodicity": {                   // aggregation == periodicity only
    "min_events": 8, "max_cv": 0.15, "min_interval_seconds": 10,
    "merge_seconds": 1, "trim_fraction": 0.1,
    "relaxed": {"min_events": 20, "max_cv": 0.35}   // optional second tier
  }
}
```

How each aggregation behaves:

| Aggregation | Fires when | Per-key state |
|---|---|---|
| `count` | at least `count` matches fall within the window | the newest `count` timestamps (`array('d')`) |
| `distinct_count` | at least `count` distinct values of `unique_values_for` fall within the window. Matches where the field is missing are not counted. | `hash(value) → last seen` for at most `count` values |
| `sum` | the sum of `sum_field` within the window reaches `count`. Window edges are approximate, to window/32. | 32 time buckets (two arrays) |
| `periodicity` | Fires if any tier holds over the newest `min_events` timestamps. The trimmed (10 % per side) coefficient of variation of the inter-arrival gaps must be ≤ `max_cv`, and the mean gap ≥ `min_interval_seconds`. Reports within `merge_seconds` of each other (for example a `flow` and a `tls` record for one connection) count once. | the newest max(tier `min_events`) timestamps, at most 64 |

Other behaviour:

- **Event time.** Windows use the event `timestamp`: epoch seconds or milliseconds, or ISO-8601 with `Z`, `+00:00` or `+0000`. A naive timestamp is treated as UTC. Events are allowed to arrive out of order.
  - If the timestamp is missing or can't be parsed, the engine uses the wall clock and increments the `no_event_time` counter.
  - A timestamp more than 300 s in the future is clamped to the wall clock (`future_clamped`). Otherwise a sender could push events "ahead" and stretch or split windows.
  - Lateness is **not** clamped, so that replays of historical datasets still work. See §8 for the consequence.
- **Cooldown.** After an alert, the key's window is cleared, and matches before `last_ts + suppress_seconds` are swallowed. They are counted, and the next alert reports them as `suppressed_since_last_alert`. Setting `count: 1` with a cooldown turns any rule into a de-duplicating rule.
- **Group keys.**
  - If **every** `group_by` field is missing, the event is skipped and counted as `skipped_missing_group_key`. It is not pooled into a shared `"unknown"` key. This trades false negatives for no cross-entity false positives.
  - If only some fields are missing, the value `"unknown"` is used for those parts.
  - Values longer than 128 characters are replaced by a SHA-256 prefix.
  - A threshold rule with no `group_by` aggregates globally under the key `*`.

## 4. State, memory bounds and concurrency

State lives in `ThresholdStateStore`, held by `ThresholdEngine` and registered with `RDFRuleCache`. It is a map of `rule_id → OrderedDict(group_key → _KeyState)`. Each `_KeyState` holds timestamps and counters, plus at most 3 slim event projections (scalars only, strings truncated to 256 characters) for the alert timeline. **Full events are never stored.** **[V]** `test_fired_events_are_samples_plus_current_event`, `test_per_key_state_is_bounded`.

**Caps and eviction:**

| Bound | Default | On overflow | Test |
|---|---|---|---|
| Keys per rule | 10,000 | The rule evicts its own least-recently-updated key, so a noisy rule cannot evict other rules' state. | `test_per_rule_cap_does_not_evict_other_rules` **[V]** |
| Keys in total | 50,000 | The least-recently-updated key of the rule holding the most keys is evicted. | `test_global_cap_evicts_from_largest_rule` **[V]** |
| Idle keys | — | Keys outside both the window and the cooldown are expired lazily, up to 8 per write, from the LRU end. | `test_idle_keys_expire` **[V]** |
| Entries per key | `count`, or ≤ 64 for periodicity, or 32 sum buckets | See §3.2. | `test_per_key_state_is_bounded` **[V]** |

**Observability.** `ThresholdEngine.get_stats()` exposes `events`, `fired`, `suppressed_cooldown`, `skipped_missing_group_key`, `future_clamped`, `no_event_time`, `evicted_rule_cap`, `evicted_global_cap`, `expired`, `keys_total` and `keys_per_rule`. These are not yet exposed through the API, because the API files are outside this change.

**Eviction is a security property.** An attacker who can create many keys, for example with spoofed source IPs, can evict partial windows, including their own. The eviction counters make this visible. It remains a limitation.

**Measured memory [V]** (`scripts/c2_eval/microbench.py --worstcase`, `results/worstcase.json`, synthetic events with 200-character command lines):

- A key held just below its firing point costs 3.7–6.3 KB, depending on the rule. Most of that is the 3 samples.
- A de-duplication key costs about 240 B.
- At the 50,000-key global cap, the worst case is therefore about **300 MB** (6.3 KB × 50k). Before the compaction commit it was about 650 MB, and the prototype's estimate was 5–6 GB.
- Operators with less memory should lower `DEFAULT_MAX_KEYS_TOTAL` / `DEFAULT_MAX_KEYS_PER_RULE` (constructor arguments of `ThresholdEngine`).
- In the high-cardinality throughput benchmark (100k events, filling the 50k-key cap), the Python heap was 55 MB, compared with 3.1 MB at the baseline (`results/microbench.txt`, run with tracemalloc). Max RSS went from about 160 to about 216 MB (without tracemalloc).

**Concurrency.** One `threading.Lock` per `ThresholdEngine` serialises each read-modify-write. Field extraction happens outside the lock. **[V]** `test_concurrent_updates_are_not_lost` (4 threads × 250 events → exactly 200 fires). The proposal's lock striping was not needed at the measured cost, because the critical section takes microseconds and the workers share the GIL anyway **[A]**.

## 5. Restart and reload

**Warm start [V]:**

- On construction, `DfNetXThreatEngine` replays the normalized events ingested during the last `max(time_window_seconds)` of the stateful rules. With the default pack that is 24 h, because of rule 30.
- The events come from `EventStore.get_recent_normalized_events`, which walks `normalized_events` backwards by id and stops at the horizon.
- They are replayed through the stateful rules only. Alerts produced by the replay are discarded.

Bounds:

- At most 100,000 events (the newest ones) are replayed, and the replay stops after 30 s. Both are configurable through `DFNETX_THRESHOLD_REPLAY_MAX_EVENTS` and `DFNETX_THRESHOLD_REPLAY_BUDGET_SECONDS`.
- `DFNETX_THRESHOLD_REPLAY=0` disables the replay.
- A failure is logged and never blocks boot.
- The summary is kept in `engine.warm_start_summary`.

Tests:

- `test_partial_window_survives_restart`: 4 failures, then a restart, then a 5th failure gives an alert. A cold engine does not alert.
- `test_cooldown_survives_restart`: no duplicate alert after the restart.
- `test_replay_is_bounded_by_horizon_and_limit`
- `test_engine_runs_warm_start_on_boot`

**Live check [V]:** on my own server (a temporary `DATA_DIR`, a free port), I ingested 4 `auth_failure` events through `/api/v1/threat/events/ingest`, restarted that server process, and sent a 5th. The result was exactly one "Brute Force Authentication" alert in `alerts`.

Limits of the replay:

- Replayed payloads are the normalized events **before** TI enrichment and crisis overrides. Rules that depend on enrichment, such as rule 14 (Tor, de-duplication only), are not restored.
- A cooldown whose triggering events are older than the replay horizon is not restored, so at most one duplicate alert per such key.
- If the 100k / 30 s limits truncate the replay, the 24 h window of rule 30 is partially lost. The summary reports `truncated_by_limit` and `stopped_by_time_budget`.

**Hot reload [V]:**

- `RDFRuleCache.load_rules`, which both the watchdog reload (`engine.reload_rules`) and `RDFHotReloader` call, fingerprints every stateful rule. The fingerprint is a SHA-256 of `mode`, `conditions`, `thresholds` and `correlation`, with runtime keys removed.
- State is dropped only for rules that changed or were removed. Unchanged rules keep their partial windows and cooldowns.
- `RDFHotReloader` no longer flushes threshold state. `clear_correlation_states()` without arguments is still a full flush.
- Tests: `test_reload_keeps_state_of_unchanged_rules_only`, `test_hot_reloader_does_not_flush_unchanged_threshold_state`.
- Before this change, the watchdog path never flushed anything, so a changed threshold kept stale state, and `RDFHotReloader` flushed everything.

## 6. Default rule pack (version 3)

### 6.1 Single source of truth

- **`dfnetx_core/rule_define_studio/default_pack.py` (`DEFAULT_RULES`) is the source of truth.** This was the proposal's recommendation: it is what every Docker install receives through `ensure_default_pack` on boot.
- `data/rule-repository/` is generated from it. It is used when `DATA_DIR=./data`, and it lets readers browse the rules.

```bash
python -m dfnetx_core.rule_define_studio.default_pack --export data/rule-repository
```

- `validation/test_default_rules.py` fails if the two sources diverge (byte-for-byte), if a file is missing or extra, or if the loader sees different rules **[V]**.
- Any change to a default rule must bump its `version`. `ensure_default_pack` only overwrites files with a lower version, so this is what lets existing `/data` volumes pick up the change (`test_ensure_default_pack_upgrades_older_installs_and_keeps_newer`).
- Regenerating the repository also aligned `confidence`/`base_risk_score` of the unchanged v1 rules (03, 11, 15) with the pack values, 85 and 75/50. Docker installs already ran with those values **[V]**.

### 6.2 Rules

`src` = `source.ip`, `dst` = `destination.ip`, `dport` = `destination.port`, host = `source.hostname` + `source.ip`, "conn types" = `flow`, `connection_attempt`, `outbound_connection`, `network_connection`, `sysmon_event_3`, `zeek_conn`. All thresholds are heuristic and have **not** been tuned on real data (§9).

| ID | Rule | v3 logic | group_by | Window | Trigger | Cooldown |
|---|---|---|---|---|---|---|
| 01 | Brute Force Authentication | `event_type` ∈ auth-failure types, or Wazuh `raw_event.rule.groups` contains `authentication_failed`. No longer matches `alert`/`wazuh_alert`. | src, dst | 300 s | ≥ 5 | 900 s |
| 02 | Network Port Scan | conn types; distinct `dport` (vertical scan) | src, dst | 60 s | ≥ 15 | 600 s |
| 03 | DNS Tunneling | **unchanged** (v1); see §8 | — | — | single | — |
| 04 | C2 Beaconing Activity | conn types + `tls`; periodicity: strict 8 / 0.15, relaxed 20 / 0.35, mean gap ≥ 10 s | src, dst, dport | 3600 s | periodic | 3600 s |
| 05 | Suspicious PowerShell | `powershell`/`pwsh` plus `-EncodedCommand` or any of its prefixes (`-e`, `-ec`, `-enc`, …, with `-` or `/`); de-duplicated | host, command line | 600 s | 1 | 600 s |
| 06 | Ransomware File Extension | `.encrypted`; windowed count | host | 60 s | ≥ 10 | 1800 s |
| 07 | Large Data Exfiltration | sum of `network.bytes_out` (catches chunked exfiltration) | src, dst | 3600 s | ≥ 500 MB | 3600 s |
| 08 | **Discovery Command Burst**, formerly "Privilege Escalation Attempt"; **remapped T1068 → Discovery T1033** | distinct `process.name` in {whoami, net, net1, nltest, systeminfo, ipconfig, quser, tasklist} | host, `user.name` | 300 s | ≥ 3 | 1800 s |
| 09 | Lateral Movement via SMB | port 445 + conn types; distinct dst (fan-out) | src | 300 s | ≥ 10 | 1800 s |
| 0a | Credential Dumping | `mimikatz.exe`; de-duplicated | host | 600 s | 1 | 600 s |
| 11, 15 | Bash history deletion, Log clearing | **unchanged** | — | — | single | — |
| 12 | Scheduled Task Creation | also requires `/create`; severity low | — | — | single | — |
| 13 | Registry Run Keys | requires `reg add` / `reg.exe add` / `Set-ItemProperty` / `New-ItemProperty` | — | — | single | — |
| 14 | Tor Network Connection | TI match; de-duplicated | src, dst | 3600 s | 1 | 3600 s |
| 16 | WMI Execution | requires `process call create` or `/node:` | — | — | single | — |
| 17 | Data Staging | severity low | — | — | single | — |
| 18 | RDP Abuse | port 3389 + conn types; distinct dst | src | 600 s | ≥ 5 | 1800 s |
| 19 | Kerberoasting | `ticket_request`; distinct `raw_event.service_name` (SPN). Grouped by src because `user.name` is not mapped by the generic/Suricata normalizers. | src | 300 s | ≥ 5 | 1800 s |
| 20 | Suspicious Download | severity low | — | — | single | — |
| 21 | LSASS Memory Dump | `procdump` **and** `lsass` | — | — | single | — |
| 22 | Suricata Web Application Attack | C2b fix. `<script`, `' or '`, `/bin/`, `vulnerabilities`, plus regexes for `union…select`, `select…from`, `xp_cmdshell` / `exec master\|xp_\|sp_`. The regexes use letter boundaries (`(?<![a-z])`), because `\b` fails after URL-encoded `%20`. Bare `select`/`exec` substrings were removed. De-duplicated. | src, dst | 300 s | 1 | 300 s |
| 23 | Suricata NIDS Signature Alert (pass-through) | de-duplicated | src, dst, signature | 300 s | 1 | 300 s |
| 24 | Suricata Network Scanner | C2b fix; de-duplicated | src | 600 s | 1 | 600 s |
| 25 | Wazuh High-Level Alert (pass-through) | de-duplicated | `rule.id`, `source.hostname` | 300 s | 1 | 300 s |
| 26 | Wazuh Rootcheck Anomaly | C2b fix. Also checks `decoder.name` and the **full** `raw_event.rule.groups`, because `threat.category` keeps only `groups[0]`. Without this, the C2b fix would have hidden syscheck alerts. | — | — | single | — |
| 27 | Suricata Network Anomaly | de-duplicated | src, dst | 300 s | 1 | 300 s |
| 28 | Suricata Executable File | C2b fix; also checks Suricata's `fileinfo.filename` | — | — | single | — |
| 29 | **IDS C2/Trojan Signature** (new; split from 04) | `event_type == alert` and the signature contains meterpreter/cobalt, or the category contains trojan / command and control | — | — | single | — |
| 30 | **Low-and-Slow Brute Force** (new) | same conditions as 01 | src, dst | 86400 s | ≥ 20 | 86400 s |

**[V]** `test_no_rule_relabels_generic_sensor_alerts`: only rules 23, 25, 26 and 29 reference `alert`/`wazuh_alert`. Every rule in the table has a behaviour test in `validation/test_default_rules.py`, except 03, 06, 0a, 11, 13–17, 20, 21, 24, 25, 27 and 28, which are covered only by schema validation and the repository consistency test.

### 6.3 Allow-listing (excluding known monitoring agents)

Add a `none` block to the rule, for example to exclude a known poller from beaconing:

```jsonc
"conditions": {
  "all":  [{"field": "event_type", "operator": "in", "value": ["flow", "tls", "..."]}],
  "none": [{"field": "destination.ip", "operator": "in", "value": ["10.0.0.50"]},
           {"field": "source.ip", "operator": "cidr", "value": "10.10.0.0/24"}]
}
```

- `cidr` takes one network per condition.
- To keep a local edit of a **default** rule from being overwritten on upgrade, set its `version` above the pack's (for example `"1003"`). Such a rule then also stops receiving upstream fixes. This is the existing `ensure_default_pack` behaviour.
- The default pack ships **no** exclusions. Which hosts are benign is site-specific.

## 7. Measurements [V], all synthetic, single machine

**Environment:** Intel Xeon @ 2.10 GHz, 2 vCPU, Python 3.13.17, Linux. Results are single-process runs with no confidence intervals.

### 7.1 Tests

`DATA_DIR=$(mktemp -d) … pytest validation/ -q -p no:cacheprovider`:

| | Result |
|---|---|
| Baseline `398b671` | 62 passed, plus the 10 `test_dfnetx_v7.py` live tests, which fail with connection refused because nothing listens on `:8000` |
| This branch | **129 passed**, plus the same 10 connection failures |
| The 10 live tests, against my own server on a free port | **10 / 10 passed**. I used a temporary copy with only `BASE_URL` rewritten. The server reported `rules_loaded: 30`. |

New test files:

| File | Tests |
|---|---|
| `test_condition_blocks.py` | 6 |
| `test_threshold_engine.py` | 28 |
| `test_default_rules.py` | 27 |
| `test_threshold_warm_start.py` | 6 |

### 7.2 Per-event latency, rule evaluation only

`scripts/c2_eval/microbench.py`; `RDFExecutor` over all rules; no DB, ML or dispatch; 100k events with high-cardinality sources; 3 runs each; `results/microbench.txt`:

| | Rules (stateful) | Events/s | Mean µs/event | p50 | p95 | p99 |
|---|---|---|---|---|---|---|
| Baseline | 28 (0) | 16,030–16,588 | 60.1–62.2 | 55.0–56.3 | 90.0–93.2 | 117.9–123.9 |
| This branch | 30 (18) | 8,725–9,011 | 110.7–114.3 | 96.8–99.8 | 162.9–171.8 | 215.5–231.9 |

- That is about **+51 µs per event** (+83 %) for rule evaluation.
- This benchmark is adversarial: the 50k-key cap is saturated, with about 41k global and 14k per-rule evictions per run.

### 7.3 End-to-end pipeline latency

`synth_eval.py`, full `process_scef_event`:

| | Mean | p95 |
|---|---|---|
| Baseline | 121.6 ms | 208.0 ms |
| This branch | 76.8 ms | 91.4 ms |

- The pipeline is *faster* overall, because far fewer events reach alert building (ML inference), storage and SOAR dispatch.
- Each run shared the 2 vCPUs with one other evaluation run, so this comparison is not controlled.

### 7.4 Time to detect

Time to detect now grows by design: an alert fires on the k-th qualifying event. For example, the 5th failure for rule 01, or the 8th connection of a 60 s beacon, about 7 minutes in.

### 7.5 Memory

See §4.

### 7.6 Synthetic before/after

> **SYNTHETIC — NOT EVALUATION EVIDENCE. Circular: thresholds, rule 30 and rule 04's relaxed tier were designed with knowledge of these scenarios (A9 and A10 in particular).**

`scripts/c2_eval/synth_eval.py`, seed 7:

- 1,788 events.
- 25 attack instances in 10 scenarios, including 2 evasion variants.
- 219 benign instances in 11 scenarios.
- Events are fed in event-time order through the full pipeline.
- The synthetic day was moved from 2026-10-26 to 2026-10-19 so that the future-timestamp clamp does not apply. The event content is otherwise identical to the prototype run.
- For A9, the expected rule set now also accepts rule 30.
- Pass-through rules 23 and 25 are excluded from instance-level false positives.

Files: `results/before.json`, `results/after.json`, `results/after_allowlist.json`.

| Metric | Baseline `398b671` | This branch | This branch + operator allow-list for B10 † |
|---|---|---|---|
| Alerts total | 2,178 | 49 | 47 |
| Alerts on benign events, total (excluding pass-through) | 1,636 (1,616) | 21 (2) | 19 (0) |
| Alert-level precision | 0.244 | 0.510 | 0.532 |
| Instance TP / FN | 25 / 0 | 25 / 0 | 25 / 0 |
| Instance FP / TN (excluding pass-through) | 219 / 0 | 2 / 217 (B10 monitoring agent) | 0 / 219 |
| Precision / Recall / F1 (instance) | 0.103 / 1.000 / 0.186 | 0.926 / 1.000 / 0.962 | 1.000 / 1.000 / 1.000 |
| FPR (instance) | 1.000 | 0.009 | 0.000 |
| Alerts per attack instance (A1–A6) | 8–100 | 1, plus 1 duplicate from rule 30 per A1 burst | same |

† The exclusion `none: destination.ip in [10.0.0.50]` on rule 04 was written knowing the label. It demonstrates the mechanism; it is not a detection result.

Notes on the table:

- The baseline's 1.0 recall comes from alerting on every event.
- 3 attack alerts carry the "wrong" rule: rule 30 also fires on the fast A1 bursts.
- The remaining benign alerts come from the pass-through rule 23 (19 alerts across the 5 B9 instances).

### 7.7 Null-model false-positive rate of the periodicity test

`scripts/c2_eval/periodicity_null_fp.py`, `results/periodicity_null_fp.json`. This measures the probability that a key with random (Poisson-like) connection gaps fires within 40 connections. It uses a null model, not labelled data.

| Tiers | exp(120 s) gaps | 11 s + exp(120 s) gaps |
|---|---|---|
| strict 8 / 0.15 only | 0.15 % | 0.26 % |
| strict 8 / 0.15 + relaxed 20 / 0.35 (**shipped**) | 0.32 % | 0.80 % |
| strict 12 / 0.15 + relaxed 20 / 0.30 | 0.08 % | 0.19 % |

- Testing a sliding window on every connection is a multiple-testing problem. The relaxed tier, which adds jitter tolerance, roughly doubles or triples the false-positive rate on random traffic.
- With thousands of chatty `(src, dst, port)` keys per hour, this means real false positives.
- The shipped values are the approved proposal values plus the requested jitter tier. They are **untuned**. Removing `relaxed` from rule 04 is a one-line change, if the dev-set false-positive rate is too high.

## 8. Known limitations and open items

1. **No real-data validation.** Every threshold is heuristic. Tune on a dev split of real telemetry, freeze, then test (§9).
2. **Recall depends on normalizer coverage [V].**
   - No normalizer emits `auth_failure`, `ticket_request`, `connection_attempt` or `outbound_connection`. Brute force works for Wazuh `authentication_failed` groups.
   - Kerberoasting needs a Wazuh 4769 mapping for `ServiceName`, and ideally `TicketEncryptionType=0x17` **[A]**.
   - `network.bytes_out` comes only from Zeek.
   - `user.name` is missing for generic/Suricata events.
   - Rule 03 is dead: `network.dns_query_length` is not populated by any normalizer, so it needs a normalizer change and a `distinct_count(dns.query)` per registered domain.
   - Rules 06 and 08 assume the host fields `source.hostname`/`source.ip` **[A]**.
3. **Evasion.**
   - Distributed brute force (many sources against one target) is missed, because rules 01 and 30 group by `src, dst`.
   - Slower than 20 attempts in 24 h is missed.
   - Beacons slower than about 3 minutes cannot reach the relaxed tier's 20 events within the 1 h window. Beacons with more than about 35 % gap variation are missed.
   - Horizontal scans (rule "02b", one port across many hosts) are not implemented.
   - Rename-evasion of `mimikatz.exe`/`procdump` is unchanged.
4. **Duplicates across rules.** Rule 30 also fires on fast bursts that rule 01 already reported. There is no cross-rule suppression; the correlation layer (M3) should merge them.
5. **Event-time trust.** Future timestamps are clamped. Past ("late") timestamps are not, so a sender who controls timestamps can backdate events outside a window. Clamping lateness would break offline replays; an ingest-time lateness bound is still open.
6. **State is per process and in memory.**
   - Several API workers or replicas do not share state. `DistributedThresholdEngine` (Redis) only supports `count` and was not touched.
   - Warm-start limits are listed in §5.
   - Eviction under key flooding is possible (§4).
7. **Cooldown hides ongoing activity.** Swallowed matches are only reported on the next alert; there is no "alert updated (n = …)" event.
8. **Not done in this change:**
   - `CrisisModeController.apply_overrides_to_rule` is still unused, and it would mutate nested threshold dicts.
   - `SequenceEngine` still uses `print`.
   - Engine stats are not exposed through the API (API files are out of scope).
   - Lock striping was not implemented.
9. **Severities are not stable rule properties.** `_build_alert` re-derives severity from the risk score, including per-source modifiers, so the same rule can be reported as `medium` or `critical`, as `repro_*.txt` shows. Report detection results per rule, not per severity.

## 9. What a real evaluation needs

Section 6 of the C2 design proposal has the full plan. In short:

- Use labelled public data, verifying licences and labels first. Candidates **[A]**: CIC-IDS2017 PCAPs replayed through Suricata/Zeek, CSE-CIC-IDS2018, UNSW-NB15, OTRF Security-Datasets, and LANL auth data. Add scripted lab runs.
- Split by time and by entity **before** tuning. Tune on dev only, then freeze and commit the rule versions together with the git hash.
- Report:
  - per-rule precision, recall and FPR at both the instance and alert level;
  - time to detect (median and p95);
  - alerts per 1,000 benign events;
  - throughput and latency percentiles;
  - peak RSS and key count over time;
  - restart behaviour.
- Use bootstrap CIs and McNemar's test for baseline vs proposed.
- Ablations: (i) baseline, (ii) + C2b fix, (iii) + stateful rules, (iv) + de-duplication of pass-through rules.
- Keep the synthetic set on this page out of the evaluation.

## 10. Reproduce

```bash
# tests (offline; the 10 live v7 tests need a server on :8000)
DATA_DIR=$(mktemp -d) DFNETX_API_KEY=testkey JWT_SECRET_KEY=<40 chars> python -m pytest validation/ -q -p no:cacheprovider
# single-event repro (rules from data/rule-repository or from the pack)
python scripts/c2_eval/repro_c2.py . repo ; python scripts/c2_eval/repro_c2.py . pack
# synthetic before/after (run against an export of 398b671 for "before")
python scripts/c2_eval/synth_eval.py <repo_root> out.json [--allowlist-beacon-dst 10.0.0.50]
# rule-evaluation latency and memory
python scripts/c2_eval/microbench.py . [--tracemalloc] ; python scripts/c2_eval/microbench.py . --worstcase
python scripts/c2_eval/periodicity_null_fp.py .
```
