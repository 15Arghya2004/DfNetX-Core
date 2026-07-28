import importlib
import os
import sys
import json
import time
import socketserver
import http.server
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

# Ensure test imports meet main startup requirements.
os.environ.setdefault("DFNETX_AUTH_ENABLED", "false")

# Defer config-dependent imports until after the temporary test environment is configured.


# Data for the HTTP feed server
SAMPLE_FEED = [
    {"ip": "203.0.113.45", "threat": "malicious", "confidence": 95, "type": "ipv4"},
    {"domain": "example.com", "threat": "phishing", "confidence": 80, "type": "domain"},
    {"url": "http://bad.example.com/payload", "threat": "malware", "confidence": 90, "type": "url"},
    {"md5": "d41d8cd98f00b204e9800998ecf8427e", "threat": "malware", "confidence": 75, "type": "md5"},
    {"sha1": "da39a3ee5e6b4b0d3255bfef95601890afd80709", "threat": "malware", "confidence": 75, "type": "sha1"},
    {"sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "threat": "malware", "confidence": 75, "type": "sha256"},
    {"unknown": "skipme", "threat": "unknown"},
    {"ip": "203.0.113.45", "threat": "duplicate", "confidence": 95, "type": "ipv4"},
    {"ip": None, "threat": "malformed", "confidence": 0}
]


class SampleHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()
        self.wfile.write(json.dumps(SAMPLE_FEED).encode('utf-8'))

    def log_message(self, format, *args):
        pass


def start_feed_server():
    server = socketserver.TCPServer(('127.0.0.1', 0), SampleHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port


def run_pipeline_validation():
    results = {
        "tests": [],
        "pass": True,
    }

    # Ensure test environment isolation and settings reload
    from dfnetx_core.config.settings import get_settings

    tmp_dir = tempfile.mkdtemp(prefix="dfnetx_test_")
    os.environ.setdefault("DFNETX_AUTH_ENABLED", "false")
    os.environ["DATA_DIR"] = tmp_dir
    os.environ["CUSTOM_FEED_URL"] = ""
    get_settings.cache_clear()
    settings = get_settings()

    # Import the application after environment variables are configured
    app_module = importlib.import_module("main")
    fastapi_app = app_module.app

    from fastapi.testclient import TestClient
    from dfnetx_core.config.settings import get_settings
    from dfnetx_core.connector_framework.connectors.custom_json import CustomJSONConnector
    from dfnetx_core.connector_framework.registry import ConnectorRegistry
    from dfnetx_core.storage.event_store import get_event_store

    # 1) HTTP feed and CUSTOM_FEED_URL
    server, port = start_feed_server()
    feed_url = f"http://127.0.0.1:{port}"
    os.environ["CUSTOM_FEED_URL"] = feed_url
    get_settings.cache_clear()
    settings = get_settings()

    results["custom_feed_url"] = {
        "input": "CUSTOM_FEED_URL set in env",
        "expected": feed_url,
        "actual": settings.CUSTOM_FEED_URL,
        "status": "PASS" if settings.CUSTOM_FEED_URL == feed_url else "FAIL"
    }
    if results["custom_feed_url"]["status"] == "FAIL":
        results["pass"] = False
        server.shutdown()
        return results

    # 2) Connector load and HTTP fetch
    connector = CustomJSONConnector()
    test_ip = "203.0.113.45"
    res = connector.enrich(test_ip)
    expected_match = True
    actual_match = bool(res)
    ip_matches = res.get("matches", []) if actual_match else []
    results["connector_enrich_ip"] = {
        "input": test_ip,
        "expected": "match 203.0.113.45",
        "actual": f"{len(ip_matches)} matches",
        "status": "PASS" if actual_match and len(ip_matches) == 1 else "FAIL"
    }
    if results["connector_enrich_ip"]["status"] == "FAIL":
        results["pass"] = False

    # 3) Non-IP types are normalized and skipped safely
    normalized = []
    skipped = []
    for entry in SAMPLE_FEED:
        out = connector._normalize_entry(entry)
        if out is None:
            skipped.append(entry)
        else:
            normalized.append(out)
    results["normalization"] = {
        "input": "ThreatFox-like feed entries",
        "expected": "7 normalized, 2 skipped",
        "actual": f"{len(normalized)} normalized, {len(skipped)} skipped",
        "status": "PASS" if len(normalized) == 7 and len(skipped) == 2 else "FAIL"
    }
    if results["normalization"]["status"] == "FAIL":
        results["pass"] = False

    # 4) Duplicate IOC handling
    dup_count = sum(1 for m in normalized if m["ioc_type"] == "ip" and m["value"] == test_ip)
    results["duplicate_ioc"] = {
        "input": "duplicate IP entries",
        "expected": "duplicate normalized but only one match",
        "actual": f"{dup_count} normalized duplicates, {len(ip_matches)} matched",
        "status": "PASS" if dup_count == 2 and len(ip_matches) == 1 else "FAIL"
    }
    if results["duplicate_ioc"]["status"] == "FAIL":
        results["pass"] = False

    # 5) Registry + ThreatIntel Enricher
    registry = ConnectorRegistry()
    config_dir = Path(settings.DATA_DIR) / "connectors"
    config_dir.mkdir(parents=True, exist_ok=True)
    with open(config_dir / "config.json", "w", encoding="utf-8") as f:
        json.dump({"custom_json": {"enabled": True}}, f)
    registry = ConnectorRegistry()
    enabled = any(c["name"] == "custom_json" and c["enabled"] for c in registry.get_all_connectors())
    results["connector_registry_enabled"] = {
        "input": "connector config file enables custom_json",
        "expected": True,
        "actual": enabled,
        "status": "PASS" if enabled else "FAIL"
    }
    if not enabled:
        results["pass"] = False

    enrich_res = registry.enrich_ip(test_ip)
    results["registry_enrich_ip"] = {
        "input": test_ip,
        "expected": "custom_json enriched result",
        "actual": f"{list(enrich_res.keys())}",
        "status": "PASS" if "custom_json" in enrich_res else "FAIL"
    }
    if results["registry_enrich_ip"]["status"] == "FAIL":
        results["pass"] = False

    # 6) Threat engine enrichment and event bus via FastAPI app lifecycle
    try:
        with TestClient(fastapi_app) as client:
            payload = {
                "event": {
                    "timestamp": "2026-07-28T12:00:00Z",
                    "event_type": "alert",
                    "src_ip": test_ip,
                    "dest_ip": "198.51.100.1",
                    "severity": "high",
                    "source_type": "suricata",
                    "alert": {"signature": "Test Attack", "severity": 1},
                    "http": {"uri": "http://bad.example.com/payload"}
                }
            }
            r = client.post("/api/v1/threat/events/ingest", json=payload)
            results["api_ingest_status"] = {
                "input": payload,
                "expected": 200,
                "actual": r.status_code,
                "status": "PASS" if r.status_code == 200 else "FAIL"
            }
            if r.status_code != 200:
                results["pass"] = False

            time.sleep(1.5)

            store = get_event_store()
            events = store.get_events(src_ip=test_ip)
            results["event_store_raw"] = {
                "input": test_ip,
                "expected": "1 raw event",
                "actual": f"{len(events)} raw event(s)",
                "status": "PASS" if len(events) >= 1 else "FAIL"
            }
            if len(events) < 1:
                results["pass"] = False

            alerts = store.get_alerts(source_type="suricata")
            results["event_store_alerts"] = {
                "input": "alerts for source_type suricata",
                "expected": ">=0 alerts",
                "actual": f"{len(alerts)}",
                "status": "PASS" if isinstance(alerts, list) else "FAIL"
            }

            iocs = store.get_iocs(ioc_type="ip")
            results["event_store_iocs"] = {
                "input": "stored IOC list",
                "expected": "list returned",
                "actual": f"{len(iocs)} ip IOCs",
                "status": "PASS" if isinstance(iocs, list) else "FAIL"
            }

            # 7) Dashboard queries should return data from event store
            dr = client.get("/api/v1/dashboard/events", params={"src_ip": test_ip})
            results["dashboard_events"] = {
                "input": test_ip,
                "expected": 200,
                "actual": dr.status_code,
                "status": "PASS" if dr.status_code == 200 else "FAIL"
            }
            if dr.status_code != 200:
                results["pass"] = False

            ar = client.get("/api/v1/dashboard/alerts")
            results["dashboard_alerts"] = {
                "input": None,
                "expected": 200,
                "actual": ar.status_code,
                "status": "PASS" if ar.status_code == 200 else "FAIL"
            }
            if ar.status_code != 200:
                results["pass"] = False
    finally:
        server.shutdown()

    return results


if __name__ == '__main__':
    report = run_pipeline_validation()
    print(json.dumps(report, indent=2))
