"""
ThresholdEngine / stateful rule execution (finding C2).

Pure unit tests (RDFExecutor + ThresholdEngine + RDFRuleCache): no DB, no
server. Rules here are written inline so the tests do not depend on the
default rule content.
"""
import copy
import threading
import time
from datetime import datetime, timedelta, timezone

from dfnetx_core.threat_engine.correlation.threshold_engine import (
    ThresholdEngine, ThresholdStateStore, _KeyState, parse_event_time,
)
from dfnetx_core.threat_engine.rdf_runtime.rdf_cache import RDFRuleCache
from dfnetx_core.threat_engine.rdf_runtime.rdf_executor import RDFExecutor
from dfnetx_core.threat_engine.rdf_runtime.rdf_hot_reload import RDFHotReloader

T0 = datetime(2026, 1, 15, 10, 0, 0, tzinfo=timezone.utc)   # in the past: future timestamps are clamped


def ts(sec):
    return (T0 + timedelta(seconds=sec)).isoformat().replace("+00:00", "Z")


def make(**engine_kwargs):
    cache = RDFRuleCache()
    te = ThresholdEngine(cache, **engine_kwargs)
    return RDFExecutor(threshold_engine=te), te, cache


def rule(rid, thresholds, conditions=None, **extra):
    r = {"rule_id": rid, "conditions": conditions or {"all": [{"field": "event_type", "operator": "equals", "value": "x"}]},
         "thresholds": thresholds}
    r.update(extra)
    return r


def ev(sec, src="1.1.1.1", dst="10.0.0.1", port=22, etype="x", **kw):
    e = {"event_type": etype, "timestamp": ts(sec), "source": {"ip": src}, "destination": {"ip": dst, "port": port}}
    e.update(kw)
    return e


def fires(ex, r, events):
    return [ex.execute_rule(e, r)[0] for e in events]


COUNT5 = {"count": 5, "time_window_seconds": 300, "group_by": ["source.ip"], "suppress_seconds": 900}


# --------------------------------------------------------------------- basics
def test_thresholds_without_mode_are_stateful():
    ex, _, _ = make()
    r = rule("r-mode", COUNT5)          # no "mode": inferred as correlation
    out = fires(ex, r, [ev(i) for i in range(5)])
    assert out == [False, False, False, False, True]


def test_rule_without_thresholds_stays_single_event():
    ex, _, _ = make()
    r = {"rule_id": "single", "conditions": {"all": [{"field": "event_type", "operator": "equals", "value": "x"}]}}
    assert fires(ex, r, [ev(0), ev(1)]) == [True, True]


def test_count_uses_event_time_window():
    ex, _, _ = make()
    r = rule("r-win", COUNT5)
    # 5 events 100 s apart span 400 s > 300 s window: no alert
    assert not any(fires(ex, r, [ev(i * 100) for i in range(5)]))
    # out-of-order events inside the window still count
    r2 = rule("r-ooo", COUNT5)
    assert fires(ex, r2, [ev(s) for s in (50, 10, 40, 20, 30)]).count(True) == 1


def test_cooldown_suppresses_then_rearms_and_reports_suppressed():
    ex, te, _ = make()
    r = rule("r-cool", COUNT5)
    first = [ex.execute_rule(ev(i), r) for i in range(20)]       # sustained burst inside cooldown
    assert [f for f, _ in first].count(True) == 1
    # after the 900 s cooldown a new burst alerts again, reporting what was swallowed
    later = [ex.execute_rule(ev(1000 + i), r) for i in range(5)]
    assert [f for f, _ in later] == [False, False, False, False, True]
    agg = later[-1][1][-1]["_aggregation"]
    assert agg["suppressed_since_last_alert"] == 15
    assert agg["aggregation"] == "count" and agg["metric"] == 5
    assert te.get_stats()["suppressed_cooldown"] == 15


def test_fired_events_are_samples_plus_current_event():
    ex, _, _ = make()
    r = rule("r-samples", COUNT5)
    res = [ex.execute_rule(ev(i, raw_event={"blob": "x" * 10000}), r) for i in range(5)]
    events = res[-1][1]
    assert len(events) == ThresholdEngine.SAMPLE_EVENTS + 1      # slim samples + current event
    assert "raw_event" not in events[0]                  # samples are slim projections
    assert events[-1]["raw_event"]["blob"]               # current event is passed through in full
    assert events[-1]["_aggregation"]["group_key"] == "1.1.1.1"


# -------------------------------------------------------------- aggregations
def test_distinct_count():
    ex, _, _ = make()
    th = {"aggregation": "distinct_count", "unique_values_for": "destination.port", "count": 10,
          "time_window_seconds": 60, "group_by": ["source.ip", "destination.ip"]}
    r = rule("r-distinct", th)
    assert not any(fires(ex, r, [ev(i, port=p) for i, p in enumerate([22, 80, 443] * 10)]))
    assert fires(ex, r, [ev(i, src="2.2.2.2", port=1000 + i) for i in range(12)]).count(True) == 1
    # distinct values seen outside the window do not count
    slow = [ev(i * 10, src="3.3.3.3", port=2000 + i) for i in range(12)]   # 10 values never within 60 s
    assert not any(fires(ex, r, slow))


def test_unique_values_for_implies_distinct_count():
    ex, _, _ = make()
    r = rule("r-legacy", {"count": 3, "time_window_seconds": 60, "unique_values_for": "destination.ip",
                          "group_by": ["source.ip"]})
    assert fires(ex, r, [ev(0, dst="a"), ev(1, dst="a"), ev(2, dst="b"), ev(3, dst="c")]) == [False, False, False, True]


def test_sum_over_window():
    ex, _, _ = make()
    th = {"aggregation": "sum", "sum_field": "network.bytes_out", "count": 1000, "time_window_seconds": 3600,
          "group_by": ["source.ip", "destination.ip"]}
    r = rule("r-sum", th)
    chunks = [ev(i * 60, network={"bytes_out": 100}) for i in range(10)]
    assert fires(ex, r, chunks) == [False] * 9 + [True]
    # the same volume spread over 10 hours never reaches the target within 1 h
    spread = [ev(i * 3600, src="9.9.9.9", network={"bytes_out": 400}) for i in range(10)]
    assert not any(fires(ex, r, spread))


BEACON = {"aggregation": "periodicity", "count": 8, "time_window_seconds": 3600,
          "group_by": ["source.ip", "destination.ip", "destination.port"], "suppress_seconds": 3600,
          "periodicity": {"min_events": 8, "max_cv": 0.15, "min_interval_seconds": 10}}


def test_periodicity_strict():
    ex, _, _ = make()
    r = rule("r-beacon", BEACON)
    periodic = fires(ex, r, [ev(60 * i, port=443) for i in range(10)])
    assert periodic.count(True) == 1 and periodic.index(True) == 7
    irregular = [0, 5, 200, 230, 900, 1000, 1500, 1520, 2400, 3000]
    assert not any(fires(ex, r, [ev(s, src="5.5.5.5", port=443) for s in irregular]))
    # too fast to be a beacon (mean interval < min_interval_seconds)
    assert not any(fires(ex, r, [ev(i * 2, src="6.6.6.6", port=443) for i in range(20)]))


def test_periodicity_merges_duplicate_reports_of_one_connection():
    ex, _, _ = make()
    r = rule("r-beacon-dup", BEACON)
    evs = []
    for i in range(8):
        evs += [ev(60 * i, port=443), ev(60 * i + 0.2, port=443)]    # flow + tls for each beacon
    assert fires(ex, r, evs).count(True) == 1


def test_periodicity_relaxed_tier_tolerates_jitter():
    import random
    rng = random.Random(3)
    t, times = 0.0, []
    for _ in range(30):
        t += 120 * rng.uniform(0.5, 1.5)          # +-50 % jitter
        times.append(t)
    ex, _, _ = make()
    strict = rule("r-strict", BEACON)
    assert not any(fires(ex, strict, [ev(s, port=443) for s in times]))
    relaxed_th = copy.deepcopy(BEACON)
    relaxed_th["periodicity"]["relaxed"] = {"min_events": 20, "max_cv": 0.35}
    relaxed = rule("r-relaxed", relaxed_th)
    out = [ex.execute_rule(ev(s, port=443), relaxed) for s in times]
    assert [f for f, _ in out].count(True) == 1
    fired_meta = next(e for f, e in out if f)[-1]["_aggregation"]["metric"]
    assert fired_meta["tier"] == "relaxed"


def test_periodicity_relaxed_tier_rejects_poisson_traffic():
    import random
    rng = random.Random(11)
    th = copy.deepcopy(BEACON)
    th["periodicity"]["relaxed"] = {"min_events": 20, "max_cv": 0.35}
    ex, _, _ = make()
    r = rule("r-poisson", th)
    hits = 0
    for host in range(30):
        t = 0.0
        evs = []
        for _ in range(40):
            t += rng.expovariate(1 / 60)
            evs.append(ev(t, src=f"10.9.0.{host}", port=443))
        hits += any(fires(ex, r, evs))
    assert hits == 0


def test_none_block_allowlists_a_periodic_monitoring_agent():
    ex, _, _ = make()
    conds = {"all": [{"field": "event_type", "operator": "equals", "value": "x"}],
             "none": [{"field": "destination.ip", "operator": "in", "value": ["10.0.0.50"]}]}
    r = rule("r-allow", BEACON, conditions=conds)
    assert not any(fires(ex, r, [ev(60 * i, dst="10.0.0.50", port=9100) for i in range(20)]))
    assert any(fires(ex, r, [ev(60 * i, dst="198.51.100.7", port=443) for i in range(20)]))


# ------------------------------------------------------------------ group_by
def test_group_keys_are_independent():
    ex, _, _ = make()
    r = rule("r-groups", COUNT5)
    mixed = []
    for i in range(4):
        mixed += [ev(i, src="a"), ev(i, src="b")]
    assert not any(fires(ex, r, mixed))                 # 8 events, but 4 per source
    assert ex.execute_rule(ev(5, src="a"), r)[0] is True


def test_missing_group_fields_are_not_pooled():
    ex, te, _ = make()
    r = rule("r-missing", COUNT5)
    no_src = [{"event_type": "x", "timestamp": ts(i), "destination": {"ip": "10.0.0.1"}} for i in range(20)]
    assert not any(fires(ex, r, no_src))
    assert te.get_stats()["skipped_missing_group_key"] == 20
    assert te.get_stats()["keys_total"] == 0


def test_partially_missing_group_fields_still_aggregate():
    ex, _, _ = make()
    r = rule("r-partial", dict(COUNT5, group_by=["source.ip", "user.name"]))
    assert fires(ex, r, [ev(i) for i in range(5)]).count(True) == 1     # user.name absent


def test_thresholds_group_by_overrides_correlation_group_by():
    ex, te, _ = make()
    r = rule("r-override", COUNT5, correlation={"group_by": ["destination.ip"]})
    fires(ex, r, [ev(0, src="a"), ev(1, src="b")])
    assert set(te.store.keys_per_rule()) == {"r-override"}
    assert te.store.keys_per_rule()["r-override"] == 2       # keyed by source.ip, not destination.ip


# -------------------------------------------------------------------- bounds
def test_per_key_state_is_bounded():
    ex, te, _ = make()
    r_count = rule("b-count", dict(COUNT5, suppress_seconds=0, count=50))
    r_dist = rule("b-dist", {"aggregation": "distinct_count", "unique_values_for": "destination.port",
                             "count": 30, "time_window_seconds": 60, "group_by": ["source.ip"]})
    r_beacon = rule("b-beacon", BEACON)
    for i in range(5000):
        e = ev(i * 0.01, port=22)                # same port -> distinct never fires
        for r in (r_count, r_dist, r_beacon):
            ex.execute_rule(e, r)
    for rid, key, cap in (("b-count", "1.1.1.1", 50), ("b-dist", "1.1.1.1", 30),
                          ("b-beacon", "1.1.1.1|10.0.0.1|22", BEACON["periodicity"]["min_events"])):
        st = te.store.get(rid, key)
        assert st is not None and len(st.data or ()) <= cap, rid
        assert len(st.samples or ()) <= ThresholdEngine.SAMPLE_EVENTS


def test_per_rule_cap_does_not_evict_other_rules():
    ex, te, _ = make(max_keys_total=1000, max_keys_per_rule=100)
    quiet = rule("quiet", COUNT5)
    noisy = rule("noisy", COUNT5)
    ex.execute_rule(ev(0, src="victim"), quiet)
    for i in range(500):
        ex.execute_rule(ev(1, src=f"spoof-{i}"), noisy)
    per_rule = te.store.keys_per_rule()
    assert per_rule["noisy"] == 100 and per_rule["quiet"] == 1
    assert te.get_stats()["evicted_rule_cap"] == 400


def test_global_cap_evicts_from_largest_rule():
    store = ThresholdStateStore(max_keys_total=10, max_keys_per_rule=100)
    for i in range(2):
        store.put("small", f"k{i}", _KeyState())
    for i in range(20):
        store.put("big", f"k{i}", _KeyState())
    assert len(store) == 10
    assert store.keys_per_rule() == {"small": 2, "big": 8}
    assert store.stats["evicted_global_cap"] == 12


def test_idle_keys_expire():
    ex, te, _ = make()
    r = rule("r-expire", dict(COUNT5, suppress_seconds=0))
    for i in range(50):
        ex.execute_rule(ev(0, src=f"h{i}"), r)
    assert te.store.keys_per_rule()["r-expire"] == 50
    for i in range(20):                       # an hour later, new traffic sweeps idle keys
        ex.execute_rule(ev(3600 + i, src="fresh"), r)
    assert te.store.keys_per_rule()["r-expire"] < 50
    assert te.get_stats()["expired"] > 0


def test_future_timestamps_are_clamped():
    ex, te, _ = make()
    r = rule("r-future", COUNT5)
    future = (datetime.now(timezone.utc) + timedelta(days=30)).isoformat()
    ex.execute_rule({"event_type": "x", "timestamp": future, "source": {"ip": "f"}}, r)
    assert te.get_stats()["future_clamped"] == 1
    st = te.store.get("r-future", "f")
    assert st.last_ts <= time.time() + 1


def test_parse_event_time_formats():
    ref = T0.timestamp()
    for value in ("2026-01-15T10:00:00Z", "2026-01-15T10:00:00+00:00", "2026-01-15T10:00:00.000000+0000",
                  "2026-01-15 10:00:00", ref, ref * 1000):
        assert abs(parse_event_time(value) - ref) < 1e-3, value
    assert parse_event_time("not a time") is None and parse_event_time(None) is None


# --------------------------------------------------------------- concurrency
def test_concurrent_updates_are_not_lost():
    ex, te, _ = make()
    r = rule("r-threads", {"count": 5, "time_window_seconds": 300, "group_by": ["source.ip"], "suppress_seconds": 0})
    fired = []
    lock = threading.Lock()

    def worker():
        local = sum(1 for _ in range(250) if ex.execute_rule(ev(0), r)[0])
        with lock:
            fired.append(local)

    threads = [threading.Thread(target=worker) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sum(fired) == 1000 // 5
    assert te.get_stats()["events"] == 1000


# ------------------------------------------------------------------- reload
def test_reload_keeps_state_of_unchanged_rules_only():
    ex, te, cache = make()
    keep = rule("00000000-0000-4000-8000-0000000000aa", COUNT5)
    change = rule("00000000-0000-4000-8000-0000000000bb", COUNT5)
    cache.load_rules({keep["rule_id"]: keep, change["rule_id"]: change})
    fires(ex, keep, [ev(i) for i in range(3)])
    fires(ex, change, [ev(i) for i in range(3)])

    changed = copy.deepcopy(change)
    changed["thresholds"]["count"] = 4
    cache.load_rules({keep["rule_id"]: copy.deepcopy(keep), changed["rule_id"]: changed})
    assert te.store.get(keep["rule_id"], "1.1.1.1") is not None
    assert te.store.get(change["rule_id"], "1.1.1.1") is None
    # the unchanged rule completes its window across the reload
    assert fires(ex, keep, [ev(3), ev(4)]) == [False, True]


def test_hot_reloader_does_not_flush_unchanged_threshold_state():
    ex, te, cache = make()
    r = rule("00000000-0000-4000-8000-0000000000cc", COUNT5)

    class _Loader:
        def load_all_rules(self):
            return {r["rule_id"]: copy.deepcopy(r)}

    class _Registry:
        def update_rules(self, rules):
            pass

    cache.load_rules(_Loader().load_all_rules())
    fires(ex, r, [ev(i) for i in range(4)])
    assert RDFHotReloader(_Registry(), _Loader(), cache).trigger_hot_reload() is True
    assert ex.execute_rule(ev(4), r)[0] is True
    cache.clear_correlation_states()               # explicit full flush still resets everything
    assert te.get_stats()["keys_total"] == 0


# -------------------------------------------------------------------- schema
def _full_rule(**thresholds):
    return {
        "rule_id": "00000000-0000-4000-8000-0000000000dd", "rule_name": "t", "description": "t", "category": "t",
        "severity": "low", "confidence": 50, "base_risk_score": 10, "version": "1",
        "mitre_mapping": [{"tactic": "Discovery", "technique_id": "T1046"}],
        "recommended_actions": [{"step": 1, "action": "x"}],
        "conditions": {"all": [{"field": "event_type", "operator": "equals", "value": "x"}],
                       "none": [{"field": "destination.ip", "operator": "in", "value": ["10.0.0.50"]}]},
        "thresholds": dict({"count": 5, "time_window_seconds": 60}, **thresholds),
    }


def test_schema_accepts_stateful_keys_and_rejects_bad_ones():
    from dfnetx_core.threat_engine.rdf_runtime.rdf_validator import RDFValidator
    v = RDFValidator()
    ok, err = v.validate_dict(_full_rule(aggregation="periodicity", group_by=["source.ip"], suppress_seconds=60,
                                         periodicity={"min_events": 8, "max_cv": 0.15,
                                                      "relaxed": {"min_events": 20, "max_cv": 0.35}}))
    assert ok, err
    assert not v.validate_dict(_full_rule(aggregation="median"))[0]
    assert not v.validate_dict(_full_rule(time_window_seconds=10 ** 6))[0]
    assert not v.validate_dict(_full_rule(group_by=[]))[0]


def test_long_group_values_are_hashed_into_short_keys():
    ex, te, _ = make()
    r = rule("r-longkey", dict(COUNT5, group_by=["process.command_line"]))
    cmd = "powershell -enc " + "A" * 5000
    fires(ex, r, [ev(i, process={"command_line": cmd}) for i in range(2)])
    (key,) = te.store._rules["r-longkey"].keys()
    assert key.startswith("h:") and len(key) < 40
