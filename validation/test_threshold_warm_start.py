"""
Threshold warm start: after a restart, stored normalized events from the last
max(time_window_seconds) are replayed through the stateful rules (alerts
muted) so partial windows and cooldowns survive. Uses a temporary SQLite
EventStore; no server.
"""
import copy
import os
import sqlite3
from datetime import datetime, timedelta, timezone

from dfnetx_core.rule_define_studio.default_pack import DEFAULT_RULES
from dfnetx_core.storage.event_store import EventStore
from dfnetx_core.threat_engine.correlation.threshold_engine import ThresholdEngine
from dfnetx_core.threat_engine.correlation.warm_start import replay_horizon_seconds, replay_recent_events
from dfnetx_core.threat_engine.rdf_runtime.rdf_cache import RDFRuleCache
from dfnetx_core.threat_engine.rdf_runtime.rdf_executor import RDFExecutor

BRUTE = copy.deepcopy(next(r for r in DEFAULT_RULES if r["rule_id"].endswith("001")))
SINGLE = copy.deepcopy(next(r for r in DEFAULT_RULES if r["rule_id"].endswith("011")))   # single-event rule
NOW = datetime.now(timezone.utc).replace(microsecond=0)


def failure(i, offset_s, src="203.0.113.9"):
    t = (NOW - timedelta(seconds=offset_s)).isoformat()
    return {"event_id": f"ws-{src}-{i}", "event_type": "auth_failure", "timestamp": t,
            "source": {"ip": src}, "destination": {"ip": "10.0.0.5"}}


def store_with(tmp_path, events):
    db = EventStore(db_path=os.path.join(str(tmp_path), "events.db"))
    for e in events:
        db.store_normalized_event(e["event_id"], e["timestamp"], e["event_type"], "info",
                                  e["source"]["ip"], e["destination"]["ip"], e)
    return db


def fresh_executor():
    return RDFExecutor(threshold_engine=ThresholdEngine(RDFRuleCache()))


def test_horizon_is_largest_stateful_window():
    assert replay_horizon_seconds([BRUTE, SINGLE]) == 300
    assert replay_horizon_seconds([SINGLE]) == 0
    assert replay_horizon_seconds(DEFAULT_RULES) == 86400        # rule 30 (24 h)


def test_partial_window_survives_restart(tmp_path):
    db = store_with(tmp_path, [failure(i, 60 - i) for i in range(4)])    # 4 failures before the "crash"
    cold = fresh_executor()
    assert cold.execute_rule(failure(4, 0), BRUTE)[0] is False            # without replay: window lost

    warm = fresh_executor()
    summary = replay_recent_events(warm, [BRUTE, SINGLE], db)
    assert summary["events_replayed"] == 4 and summary["muted_fires"] == 0
    assert warm.execute_rule(failure(4, 0), BRUTE)[0] is True             # 5th failure completes the window


def test_cooldown_survives_restart(tmp_path):
    db = store_with(tmp_path, [failure(i, 120 - i) for i in range(6)])    # alerted before the crash
    warm = fresh_executor()
    summary = replay_recent_events(warm, [BRUTE], db)
    assert summary["muted_fires"] == 1                                     # replayed alert is not emitted
    later = [warm.execute_rule(failure(10 + i, 0), BRUTE)[0] for i in range(10)]
    assert not any(later)                                                  # no duplicate after restart


def test_replay_is_bounded_by_horizon_and_limit(tmp_path):
    db = store_with(tmp_path, [failure(i, 10, src=f"10.0.0.{i}") for i in range(50)])
    conn = sqlite3.connect(db.db_path)
    old = (NOW - timedelta(hours=2)).strftime("%Y-%m-%d %H:%M:%S")
    conn.execute("UPDATE normalized_events SET created_at = ? WHERE id <= 20", (old,))
    conn.commit()
    conn.close()
    assert len(db.get_recent_normalized_events(300)) == 30                 # ingested > 300 s ago: skipped
    summary = replay_recent_events(fresh_executor(), [BRUTE], db, max_events=10)
    assert summary["events_read"] == 10 and summary["truncated_by_limit"] is True
    newest = db.get_recent_normalized_events(300, limit=10)
    assert [e["event_id"] for e in newest] == [f"ws-10.0.0.{i}-{i}" for i in range(40, 50)]   # newest, oldest first


def test_replay_without_stateful_rules_reads_nothing(tmp_path):
    db = store_with(tmp_path, [failure(0, 1)])
    summary = replay_recent_events(fresh_executor(), [SINGLE], db)
    assert summary["events_read"] == 0


def test_engine_runs_warm_start_on_boot(tmp_path, monkeypatch):
    from dfnetx_core.rule_define_studio.default_pack import ensure_default_pack
    from dfnetx_core.threat_engine import engine as engine_mod

    rules_dir = tmp_path / "rules"
    ensure_default_pack(str(rules_dir))
    db = store_with(tmp_path, [failure(i, 60 - i) for i in range(4)])
    monkeypatch.setattr("dfnetx_core.storage.event_store.get_event_store", lambda: db)
    monkeypatch.setenv("DFNETX_THRESHOLD_REPLAY", "1")
    eng = engine_mod.DfNetXThreatEngine(rules_dir=str(rules_dir), custom_rules_dir=str(tmp_path / "none"))
    assert eng.warm_start_summary["events_replayed"] == 4
    brute = next(r for r in eng.registry.get_all_rules() if r["rule_id"].endswith("001"))
    assert eng.executor.execute_rule(failure(4, 0), brute)[0] is True

    monkeypatch.setenv("DFNETX_THRESHOLD_REPLAY", "0")
    eng2 = engine_mod.DfNetXThreatEngine(rules_dir=str(rules_dir), custom_rules_dir=str(tmp_path / "none"))
    assert eng2.warm_start_summary is None
