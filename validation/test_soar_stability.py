"""
Regression tests for SOAR engine lifecycle and automated-response idempotency.

Bug fixed: ResponseCollector created a new SOAREngine per investigation, each starting
4 worker threads + 1 event-bus poll thread that were never stopped. Every live instance then
re-executed every later soar.trigger, producing O(n^2) duplicate actions and eventual OOM.
"""
import threading
import uuid

from dfnetx_core.investigation_engine.collectors.response_collector import ResponseCollector
from dfnetx_core.response_engine.soar_engine import get_soar_engine


def test_response_collector_does_not_spawn_threads():
    get_soar_engine()  # make sure the singleton (and its threads) already exist
    before = threading.active_count()
    collector = ResponseCollector()
    for _ in range(50):
        result = collector.collect(source_ip="198.51.100.77")
        assert set(result) == {"executed", "pending", "recommended"}
    after = threading.active_count()
    assert after <= before, f"thread leak: {before} -> {after}"


def test_soar_singleton_is_shared():
    assert get_soar_engine() is get_soar_engine()


def test_automated_playbook_runs_once_per_incident():
    engine = get_soar_engine()
    incident_id = f"CHN-TEST-{uuid.uuid4().hex[:8]}"
    ctx = {"chain_id": incident_id, "source_ip": "198.51.100.88", "severity": "high"}
    for _ in range(5):
        engine._execute_playbook("block_attacker", ctx)
    rows = [a for a in engine.get_audit_log(limit=500)
            if a.get("incident_id") == incident_id and a.get("action_type") == "block_ip"]
    assert len(rows) == 1, f"expected exactly one block_ip for {incident_id}, got {len(rows)}"


def test_manual_actions_are_not_deduplicated():
    engine = get_soar_engine()
    incident_id = f"MAN-TEST-{uuid.uuid4().hex[:8]}"
    engine.execute_action("create_ticket", "198.51.100.99", incident_id=incident_id)
    engine.execute_action("create_ticket", "198.51.100.99", incident_id=incident_id)
    rows = [a for a in engine.get_audit_log(limit=500) if a.get("incident_id") == incident_id]
    assert len(rows) == 2


def test_unimplemented_enforcement_is_recorded_as_simulated(monkeypatch):
    """block_ip / disable_account have no enforcement connector; the audit trail must say so."""
    monkeypatch.delenv("SLACK_WEBHOOK_URL", raising=False)
    engine = get_soar_engine()
    incident_id = f"SIM-TEST-{uuid.uuid4().hex[:8]}"
    r1 = engine.execute_action("block_ip", "198.51.100.120", incident_id=incident_id)
    r2 = engine.execute_action("notify_soc", "soc-channel", incident_id=incident_id, payload={"severity": "high"})
    assert r1["status"] == "success" and r1["simulation"] is True
    assert r2["status"] == "success" and r2["simulation"] is True  # no webhook configured
    rows = {a["action_type"]: a for a in engine.get_audit_log(limit=500) if a.get("incident_id") == incident_id}
    assert rows["block_ip"]["simulation_mode"] == 1
    assert rows["notify_soc"]["simulation_mode"] == 1
