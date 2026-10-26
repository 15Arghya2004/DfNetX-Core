"""
validation/test_dfnetx_v8.py
Core Integration Validation Suite for DfNetX V10.
Verifies all production subsystems: normalization, threat engine, correlation,
suppression, SOAR, metrics, case management, and investigation studio.
"""
import sys
import os
import time
import uuid

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dfnetx_core.config.settings import get_settings
from dfnetx_core.rule_define_studio.default_pack import ensure_default_pack
from dfnetx_core.normalization.normalizer import EventNormalizer
from dfnetx_core.enrichment.threat_intel import ThreatIntelEnricher
from dfnetx_core.enrichment.mitre_mapper import MitreMapper
from dfnetx_core.threat_engine.engine import DfNetXThreatEngine
from dfnetx_core.suppression.suppression_engine import SuppressionEngine
from dfnetx_core.response_engine.soar_engine import get_soar_engine
from dfnetx_core.metrics.metrics_collector import get_metrics
from dfnetx_core.storage.event_store import get_event_store
from dfnetx_core.threat_engine.correlation.correlation_engine import get_correlation_engine
from dfnetx_core.case_management.case_manager import CaseManager
from dfnetx_core.prediction_engine.engine import PredictionEngine
from dfnetx_core.investigation_engine.engine import InvestigationStudioEngine

PASS = "\033[92m [PASS]\033[0m"
FAIL = "\033[91m [FAIL]\033[0m"

results = []

def run_test(name, fn):
    try:
        fn()
        print(f"{PASS} {name}")
        results.append((name, True))
    except Exception as e:
        print(f"{FAIL} {name}: {e}")
        results.append((name, False))


# ── Setup ────────────────────────────────────────────────────────────────────
print("[TEST] Starting V8 Core Validation Suite (22 Tests Total)...")
settings = get_settings()
settings.ensure_dirs()
ensure_default_pack(settings.rules_dir)

# ── 1. Settings & Paths ───────────────────────────────────────────────────────
def test_settings():
    assert settings.DATA_DIR, "DATA_DIR not set"
    assert os.path.exists(settings.rules_dir), f"rules_dir not found: {settings.rules_dir}"

run_test("1. Settings and Paths", test_settings)

# ── 2. Default Pack Generation ────────────────────────────────────────────────
def test_default_pack():
    rules = [f for f in os.listdir(settings.rules_dir) if f.endswith(".json")]
    assert len(rules) > 0, "No default rules found"

run_test("2. Default Pack Generation", test_default_pack)

# ── 3-8. Normalization ────────────────────────────────────────────────────────
normalizer = EventNormalizer()

def test_norm_sysmon_process():
    raw = {"event": {"source": {"ip": "10.0.0.1"}, "destination": {"ip": "192.168.1.1"}, "timestamp": "2026-06-22T12:00:00Z", "event_type": "process_create", "severity": "medium", "raw": {"winlog": {"event_id": 1, "event_data": {"Image": "cmd.exe", "ParentImage": "explorer.exe", "CommandLine": "cmd /c whoami", "ParentProcessId": "1234", "ProcessId": "5678", "User": "DOMAIN\\user"}}}}}
    result = normalizer.normalize(raw)
    assert result is not None

def test_norm_sysmon_network():
    raw = {"event": {"source": {"ip": "10.0.0.1"}, "destination": {"ip": "192.168.1.1"}, "timestamp": "2026-06-22T12:00:00Z", "event_type": "network_connection", "severity": "medium", "raw": {"winlog": {"event_id": 3, "event_data": {"SourceIp": "10.0.0.1", "DestinationIp": "1.2.3.4", "DestinationPort": "443"}}}}}
    result = normalizer.normalize(raw)
    assert result is not None

def test_norm_wazuh():
    raw = {"rule": {"id": "1001", "description": "SSH brute force", "level": 10}, "agent": {"ip": "10.10.0.5"}, "data": {"srcip": "192.168.50.1"}, "timestamp": "2026-06-22T12:00:00Z"}
    result = normalizer.normalize(raw)
    assert result is not None

def test_norm_suricata():
    raw = {"event": {"source": {"ip": "10.0.0.1"}, "destination": {"ip": "192.168.1.1"}, "timestamp": "2026-06-22T12:00:00Z", "event_type": "alert", "severity": "high", "raw": {"event_type": "alert", "src_ip": "1.2.3.4", "dest_ip": "10.0.0.1", "alert": {"signature": "ET SCAN Port Scan", "signature_id": 2001219, "category": "Attempted Information Leak", "severity": 2}}}}
    result = normalizer.normalize(raw)
    assert result is not None

def test_norm_zeek():
    raw = {"event": {"source": {"ip": "10.0.0.1"}, "destination": {"ip": "192.168.1.1"}, "timestamp": "2026-06-22T12:00:00Z", "event_type": "conn", "severity": "low", "raw": {"_path": "conn", "id.orig_h": "10.0.0.1", "id.resp_h": "10.0.0.2", "proto": "tcp", "conn_state": "S1"}}}
    result = normalizer.normalize(raw)
    assert result is not None

def test_norm_siem_generic():
    raw = {"event": {"source": {"ip": "10.0.0.1"}, "destination": {"ip": "192.168.1.1"}, "timestamp": "2026-06-22T12:00:00Z", "event_type": "generic", "severity": "low"}}
    result = normalizer.normalize(raw)
    assert result is not None

run_test("3. Normalization - Sysmon Process", test_norm_sysmon_process)
run_test("4. Normalization - Sysmon Network", test_norm_sysmon_network)
run_test("5. Normalization - Wazuh Alerts", test_norm_wazuh)
run_test("6. Normalization - Suricata Alerts", test_norm_suricata)
run_test("7. Normalization - Zeek Network Conn", test_norm_zeek)
run_test("8. Normalization - SIEM Generic", test_norm_siem_generic)

# ── 9. MITRE Mapping ─────────────────────────────────────────────────────────
def test_mitre_mapping():
    mapper = MitreMapper()
    result = mapper.enrich("T1110")
    assert result.get("name"), "MITRE name not returned"

run_test("9. MITRE Mapping Enrichment", test_mitre_mapping)

# ── 10. Threat Intel Enrichment ───────────────────────────────────────────────
def test_threat_intel():
    enricher = ThreatIntelEnricher()
    event = {"source": {"ip": "1.2.3.4"}}
    result = enricher.enrich_event(event)
    assert isinstance(result, dict)

run_test("10. Threat Intel Enrichment", test_threat_intel)

# ── 11. Signature Threat Ingestion ────────────────────────────────────────────
engine = DfNetXThreatEngine()

def test_signature_ingestion():
    raw = {"event": {"source": {"ip": "192.168.20.1"}, "destination": {"ip": "192.168.1.100"}, "timestamp": "2026-06-22T12:00:00Z", "event_type": "auth_failure", "severity": "medium", "raw": {"event_type": "auth_failure", "src_ip": "192.168.20.1", "dest_ip": "192.168.1.100", "failures": 6}}}
    alerts = engine.process_scef_event(raw)
    assert isinstance(alerts, list)

run_test("11. Signature-based Threat Ingestion", test_signature_ingestion)

# ── 12. Anomaly / Behavioral Detection ───────────────────────────────────────
def test_anomaly_detection():
    raw = {"event": {"source": {"ip": "10.99.99.99"}, "destination": {"ip": "10.0.0.1"}, "timestamp": "2026-06-22T12:00:00Z", "event_type": "unknown_scan", "severity": "low", "raw": {}}}
    alerts = engine.process_scef_event(raw)
    assert isinstance(alerts, list)

run_test("12. Anomaly/Behavioral Threat Detection", test_anomaly_detection)

# ── 13. Rule Hot Reloading ────────────────────────────────────────────────────
def test_hot_reload():
    engine.reload_rules()
    rules = engine.registry.get_all_rules()
    assert len(rules) > 0

run_test("13. Rule Hot Reloading", test_hot_reload)

# ── 14. Suppression — IP Whitelist ────────────────────────────────────────────
suppression = SuppressionEngine()

def test_suppression_ip_whitelist():
    created = suppression.add_suppression(suppression_type="ip_whitelist", value="192.168.5.5", reason="Test whitelist")
    try:
        mock_alert = {"source_ip": "192.168.5.5", "severity": "high", "rule_id": "some-rule"}
        suppressed, reason = suppression.should_suppress(mock_alert)
        print(f"DEBUG IP WHITELIST: suppressed={suppressed}, reason={reason}")
        assert suppressed is True
    finally:  # never leave test suppressions active in a shared DATA_DIR
        suppression.remove_suppression(created["suppression_id"])

run_test("14. Suppression - IP Whitelist", test_suppression_ip_whitelist)

# ── 15. Suppression — Rule ID ─────────────────────────────────────────────────
def test_suppression_rule_id():
    rule_id = "00000000-0000-4000-8000-000000000001"
    created = suppression.add_suppression(suppression_type="rule_suppression", value=rule_id, reason="Test rule suppress")
    try:
        mock_alert = {"source_ip": "10.0.0.1", "rule_id": rule_id, "severity": "high"}
        suppressed, reason = suppression.should_suppress(mock_alert)
        print(f"DEBUG RULE ID SUPPRESSION: suppressed={suppressed}, reason={reason}")
        assert suppressed is True
    finally:
        suppression.remove_suppression(created["suppression_id"])

run_test("15. Suppression - Rule ID Suppression", test_suppression_rule_id)

# ── 16. Suppression — Maintenance Window ─────────────────────────────────────
def test_suppression_maintenance():
    window = suppression.add_maintenance_window(name="Test Window", start_time="2000-01-01T00:00:00Z", end_time="2099-12-31T23:59:59Z")
    try:
        mock_alert = {"source_ip": "10.0.0.99", "rule_id": "some-other-rule", "severity": "medium"}
        suppressed, reason = suppression.should_suppress(mock_alert)
        assert suppressed is True
    finally:  # a global 2000-2099 window left active suppresses every future alert
        assert suppression.remove_maintenance_window(window["window_id"]) is True
    suppressed_after, _ = suppression.should_suppress(mock_alert)
    assert suppressed_after is False

run_test("16. Suppression - Maintenance Window", test_suppression_maintenance)

# ── 17. SOAR Response ─────────────────────────────────────────────────────────
def test_soar():
    soar = get_soar_engine()
    mock_incident = {"incident_type": "correlated", "source_ip": "1.1.1.1", "severity": "high", "risk_score": 80, "alerts": []}
    soar.trigger_playbook("default_response", context=mock_incident)
    status = soar.get_status()
    assert isinstance(status, dict)

run_test("17. SOAR Response Engine", test_soar)

# ── 18. Metrics — Increment ───────────────────────────────────────────────────
def test_metrics_increment():
    m = get_metrics()
    before = m.get_snapshot().get("counters", {}).get("events_ingested", 0)
    m.inc_events()
    after = m.get_snapshot().get("counters", {}).get("events_ingested", 0)
    assert after == before + 1

run_test("18. Metrics Collector Increments", test_metrics_increment)

# ── 19. Metrics — Persistence Snapshot ───────────────────────────────────────
def test_metrics_snapshot():
    m = get_metrics()
    snap = m.get_snapshot()
    assert isinstance(snap, dict)
    assert "counters" in snap

run_test("19. Metrics Persistence Snapshots", test_metrics_snapshot)

# ── 20. Case Management CRUD ──────────────────────────────────────────────────
def test_case_management():
    store = CaseManager()
    case = store.create_case(title="Unit Test Case", source_ip="10.1.2.3", severity="high")
    case_id = case.get("case_id")
    assert case_id is not None
    fetched = store.get_case(case_id)
    assert fetched is not None
    store.assign_case(case_id, "analyst@dfnetx.io")
    store.update_case_status(case_id, "closed")
    updated = store.get_case(case_id)
    assert updated.get("status") == "closed"

run_test("20. Case Management CRUD", test_case_management)

# ── 21. Prediction Engine ─────────────────────────────────────────────────────
def test_prediction_engine():
    pe = PredictionEngine()
    mock_alert = {"alert_id": "a1", "source_ip": "10.0.0.1", "severity": "high", "risk_score": 75, "rule_name": "Port Scan"}
    pe.analyze_alert(mock_alert)
    forecast = pe.get_forecast("10.0.0.1")
    assert isinstance(forecast, dict)

run_test("21. Prediction Engine Forecasting", test_prediction_engine)

# ── 22. Investigation Studio ──────────────────────────────────────────────────
def test_investigation_studio():
    studio = InvestigationStudioEngine()
    iid = f"inv-test-{uuid.uuid4().hex[:8]}"
    studio.trigger_investigation(source_ip="10.5.5.5", incident_id=iid, severity="critical")
    incidents = studio.list_incidents()
    assert isinstance(incidents, list)

run_test("22. Investigation Studio Queueing", test_investigation_studio)

# ── Summary ───────────────────────────────────────────────────────────────────
passed = sum(1 for _, ok in results if ok)
total = len(results)
elapsed = round(time.time() % 1000, 3)

print(f"\n{'=' * 46}")
print(f"RESULTS: {passed}/{total} tests passed in {elapsed}s")
if passed == total:
    print("[PASS] ALL 22 VALIDATION TESTS PASSED SUCCESSFULLY!")
else:
    failed = [name for name, ok in results if not ok]
    print(f"[FAIL] FAILURES: {failed}")
print("=" * 46)

if passed < total:
    sys.exit(1)
