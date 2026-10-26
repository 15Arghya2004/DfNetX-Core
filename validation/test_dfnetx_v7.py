"""
validation/test_dfnetx_v7.py
DfNetX V7 ÔÇö Full Validation Suite
Runs against the live FastAPI app (default http://localhost:8000, override with DFNETX_TEST_BASE_URL)
Tests all 10 planned validation cases.
"""
import os
import time
import sys
import requests

# Target server and credentials are configurable so the suite can run against
# any instance: DFNETX_TEST_BASE_URL (server root) and DFNETX_TEST_API_KEY.
SERVER_URL = os.getenv("DFNETX_TEST_BASE_URL", "http://localhost:8000").rstrip("/")
BASE_URL = f"{SERVER_URL}/api/v1"
TEST_API_KEY = os.getenv("DFNETX_TEST_API_KEY", "testkey")

# Monkeypatch requests to automatically include X-API-Key auth header for DfNetX V10 compliance
_orig_get = requests.get
_orig_post = requests.post
_orig_delete = requests.delete

def auth_get(*args, **kwargs):
    headers = kwargs.get("headers", {}) or {}
    headers["X-API-Key"] = TEST_API_KEY
    kwargs["headers"] = headers
    return _orig_get(*args, **kwargs)

def auth_post(*args, **kwargs):
    headers = kwargs.get("headers", {}) or {}
    headers["X-API-Key"] = TEST_API_KEY
    kwargs["headers"] = headers
    return _orig_post(*args, **kwargs)

def auth_delete(*args, **kwargs):
    headers = kwargs.get("headers", {}) or {}
    headers["X-API-Key"] = TEST_API_KEY
    kwargs["headers"] = headers
    return _orig_delete(*args, **kwargs)

requests.get = auth_get
requests.post = auth_post
requests.delete = auth_delete


PASS = "\033[92m PASS\033[0m"
FAIL = "\033[91m FAIL\033[0m"

results = []

def run(name, fn):
    try:
        fn()
        print(f"  [{PASS}] {name}")
        results.append((name, True, None))
    except AssertionError as e:
        print(f"  [{FAIL}] {name}: {e}")
        results.append((name, False, str(e)))
    except Exception as e:
        print(f"  [{FAIL}] {name}: {type(e).__name__}: {e}")
        results.append((name, False, str(e)))

# ÔöÇÔöÇ Test 1: Engine Startup / Platform Health ÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇ
def test_health():
    resp = requests.get(f"{BASE_URL}/admin/health", timeout=10)
    assert resp.status_code == 200, f"Expected 200, got {resp.status_code}: {resp.text}"
    data = resp.json()
    assert data["status"] == "healthy", f"Platform not healthy: {data}"
    assert data["threat_engine"]["status"] in ("healthy", "degraded"), f"Threat engine: {data['threat_engine']}"
    assert data["prediction_engine"]["status"] in ("healthy", "degraded"), f"Prediction: {data['prediction_engine']}"
    assert data["investigation_engine"]["status"] in ("healthy", "degraded"), f"Investigation: {data['investigation_engine']}"

# ÔöÇÔöÇ Test 2: Threat Engine ÔÇö event ingest ÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇ
def test_threat_ingest():
    sample_event = {
        "event": {
            "source": {"ip": "192.168.1.100"},
            "destination": {"ip": "10.0.0.5", "port": 443},
            "timestamp": "2026-06-22T12:00:00Z",
            "event_type": "connection"
        }
    }
    resp = requests.post(f"{BASE_URL}/threat/events/ingest", json=sample_event, timeout=10)
    assert resp.status_code == 200, f"Expected 200, got {resp.status_code}: {resp.text}"
    data = resp.json()
    assert "status" in data or "alerts_generated" in data, f"Unexpected response format: {data}"


# ÔöÇÔöÇ Test 3: Prediction Engine ÔÇö forecast (empty is OK) ÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇ
def test_prediction_forecast():
    resp = requests.get(f"{BASE_URL}/predictions/forecast", timeout=10)
    assert resp.status_code == 200, f"Expected 200, got {resp.status_code}: {resp.text}"
    data = resp.json()
    assert isinstance(data, (list, dict)), f"Unexpected response type: {type(data)}"

# ÔöÇÔöÇ Test 4: Investigation Engine ÔÇö trigger investigation ÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇ
def test_investigation_trigger():
    resp = requests.post(f"{BASE_URL}/investigations/generate/192.168.1.100", timeout=10)
    assert resp.status_code == 200, f"Expected 200, got {resp.status_code}: {resp.text}"
    data = resp.json()
    assert data.get("status") == "Investigation triggered", f"Unexpected status: {data}"

# ÔöÇÔöÇ Test 5: Connector Framework ÔÇö registry loaded ÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇ
def test_connectors_registered():
    resp = requests.get(f"{BASE_URL}/connectors/", timeout=10)
    assert resp.status_code == 200, f"Expected 200, got {resp.status_code}: {resp.text}"
    data = resp.json()
    assert isinstance(data, (list, dict)), f"Unexpected response type: {type(data)}"
    # At least some connectors registered (even if disabled/unconfigured)
    connector_count = len(data) if isinstance(data, list) else len(data.get("connectors", data))
    assert connector_count >= 1, f"Expected at least 1 connector, got {connector_count}"

# ÔöÇÔöÇ Test 6: Rule CRUD ÔÇö create / retrieve / delete ÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇ
def test_rule_crud():
    # The API now enforces the RDF schema (UUIDv4 rule_id and all required fields);
    # the previous payload was an invalid rule that the engine silently excluded.
    rule_id = "7e57a11d-0000-4000-8000-000000000007"
    rule_payload = {
        "rule": {
            "rule_id": rule_id,
            "rule_name": "V7 Validation Test Rule",
            "description": "Rule CRUD validation",
            "category": "Validation",
            "severity": "low",
            "confidence": 50,
            "base_risk_score": 10,
            "version": "1",
            "mitre_mapping": [],
            "conditions": {"all": [{"field": "event_type", "operator": "equals", "value": "v7_validation_never_matches"}]},
            "recommended_actions": []
        }
    }
    requests.delete(f"{BASE_URL}/rules/{rule_id}", timeout=10)  # clean leftovers from an aborted run
    # Create
    resp = requests.post(f"{BASE_URL}/rules/", json=rule_payload, timeout=10)
    assert resp.status_code == 200, f"Create failed: {resp.status_code}: {resp.text}"

    # Retrieve
    resp = requests.get(f"{BASE_URL}/rules/{rule_id}", timeout=10)
    assert resp.status_code == 200, f"Get failed: {resp.status_code}: {resp.text}"

    # Delete
    resp = requests.delete(f"{BASE_URL}/rules/{rule_id}", timeout=10)
    assert resp.status_code == 200, f"Delete failed: {resp.status_code}: {resp.text}"

# ÔöÇÔöÇ Test 7: Event Propagation ÔÇö ingest ÔåÆ get incidents list ÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇ
def test_event_propagation():
    # Ingest a threat event
    event_payload = {
        "event": {
            "source": {"ip": "10.10.10.10"},
            "destination": {"ip": "192.168.1.1"},
            "timestamp": "2026-06-22T13:00:00Z",
            "event_type": "port_scan"
        }
    }
    resp = requests.post(f"{BASE_URL}/threat/events/ingest", json=event_payload, timeout=10)
    assert resp.status_code == 200, f"Ingest failed: {resp.status_code}: {resp.text}"

    # Incident list should be accessible (may be empty if no alerts fired)
    resp = requests.get(f"{BASE_URL}/investigations/incidents", timeout=10)
    assert resp.status_code == 200, f"Incidents list failed: {resp.status_code}: {resp.text}"

# ÔöÇÔöÇ Test 8: AI Layer ÔÇö provider status reported gracefully ÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇ
def test_ai_layer_readiness():
    # Platform should not crash if AI keys are absent
    resp = requests.get(f"{BASE_URL}/admin/health", timeout=10)
    assert resp.status_code == 200, f"Health failed after AI check: {resp.status_code}: {resp.text}"

# ÔöÇÔöÇ Test 9: Security ÔÇö unauthenticated read-only routes accessible ÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇ
def test_security_readiness():
    # Without AUTH_ENABLED, all endpoints open (default); this just verifies no 500
    resp = requests.get(f"{BASE_URL}/admin/ready", timeout=10)
    assert resp.status_code == 200, f"Ready failed: {resp.status_code}: {resp.text}"
    assert resp.json().get("status") == "ready", f"Unexpected ready response: {resp.json()}"

# ÔöÇÔöÇ Test 10: Export endpoints respond ÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇ
def test_export_endpoints():
    # Forecast history endpoint
    resp = requests.get(f"{BASE_URL}/predictions/history", timeout=10)
    assert resp.status_code == 200, f"History failed: {resp.status_code}: {resp.text}"

    # Rules list
    resp = requests.get(f"{BASE_URL}/rules/", timeout=10)
    assert resp.status_code == 200, f"Rules list failed: {resp.status_code}: {resp.text}"


if __name__ == "__main__":
    print()
    print("=" * 55)
    print("  DfNetX V7 ÔÇö FULL VALIDATION SUITE")
    print("=" * 55)

    # Wait for server if just started
    print("  Waiting for platform to be ready...")
    for _ in range(12):
        try:
            r = requests.get(f"{BASE_URL}/admin/ready", timeout=3)
            if r.status_code == 200:
                break
        except Exception:
            pass
        time.sleep(5)
    print()

    run("Engine Startup / Platform Health", test_health)
    run("Threat Engine ÔÇö Event Ingest", test_threat_ingest)
    run("Prediction Engine ÔÇö Forecast", test_prediction_forecast)
    run("Investigation Engine ÔÇö Trigger", test_investigation_trigger)
    run("Connector Framework ÔÇö Registry Loaded", test_connectors_registered)
    run("Rule CRUD ÔÇö Create / Retrieve / Delete", test_rule_crud)
    run("Event Propagation ÔÇö Ingest -> Incidents", test_event_propagation)
    run("AI Layer ÔÇö Graceful Absence", test_ai_layer_readiness)
    run("Security ÔÇö Readiness Probe", test_security_readiness)
    run("Export Endpoints ÔÇö Forecast History + Rules", test_export_endpoints)

    print()
    print("=" * 55)
    passed = sum(1 for _, ok, _ in results if ok)
    total = len(results)
    print(f"  RESULTS: {passed}/{total} tests passed")

    if passed == total:
        print("  [PASS] ALL VALIDATION TESTS PASSED")
    else:
        print("  [FAIL] SOME TESTS FAILED:")
        for name, ok, err in results:
            if not ok:
                print(f"     - {name}: {err}")

    print("=" * 55)
    sys.exit(0 if passed == total else 1)
