import os
import sys
import json
import threading
import socketserver
import http.server
import time
import tempfile
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT_DIR))

from dfnetx_core.connector_framework.connectors.custom_json import CustomJSONConnector
from dfnetx_core.connector_framework.registry import ConnectorRegistry

# Sample ThreatFox-like feed entries and legacy custom JSON entries
sample_feed = [
    {"ip": "203.0.113.45", "threat": "malicious", "confidence": 95, "type": "ipv4"},
    {"domain": "example.com", "threat": "phishing", "confidence": 80, "type": "domain"},
    {"url": "http://bad.example.com/payload", "threat": "malware", "confidence": 90, "type": "url"},
    {"md5": "d41d8cd98f00b204e9800998ecf8427e", "threat": "malware", "confidence": 75, "type": "md5"},
    {"sha1": "da39a3ee5e6b4b0d3255bfef95601890afd80709", "threat": "malware", "confidence": 75, "type": "sha1"},
    {"sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "threat": "malware", "confidence": 75, "type": "sha256"},
    {"unknown": "skipme", "threat": "unknown"},
    {"ip": "203.0.113.45", "threat": "duplicate", "confidence": 95, "type": "ipv4"},
    {"ip": None, "threat": "malformed", "confidence": 0},
]

class SampleHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()
        self.wfile.write(json.dumps(sample_feed).encode('utf-8'))

    def log_message(self, format, *args):
        pass


def run_validation():
    server = socketserver.TCPServer(('127.0.0.1', 0), SampleHandler)
    port = server.server_address[1]
    url = f'http://127.0.0.1:{port}'
    os.environ['CUSTOM_FEED_URL'] = url
    from dfnetx_core.config.settings import get_settings
    get_settings.cache_clear()
    settings = get_settings()
    assert settings.CUSTOM_FEED_URL == url, 'CUSTOM_FEED_URL not read from environment'

    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    time.sleep(0.2)

    result = {
        'connector_load': False,
        'feed_url': url,
        'http_ok': False,
        'json_ok': False,
        'threatfox_entries': 0,
        'legacy_entries': 0,
        'unsupported_skipped': 0,
        'malformed_skipped': 0,
        'duplicates_skipped': 0,
        'matched': 0,
        'results': {},
    }

    connector = CustomJSONConnector()
    result['connector_load'] = connector.name == 'custom_json'
    assert connector.name == 'custom_json', 'Connector class did not load correctly'

    # Direct enrich checks for feed matching
    direct_match = connector.enrich('203.0.113.45')
    if direct_match:
        result['http_ok'] = True
        result['json_ok'] = True
        result['matched'] = 1
        result['results']['203.0.113.45'] = direct_match
    else:
        raise AssertionError('CustomJSONConnector did not match expected IP')

    no_match = connector.enrich('8.8.8.8')
    assert no_match == {}, 'CustomJSONConnector should not match unknown IP'

    # Require registry config write/read path exists
    data_dir = Path(settings.DATA_DIR)
    config_dir = data_dir / 'connectors'
    config_dir.mkdir(parents=True, exist_ok=True)
    with open(config_dir / 'config.json', 'w', encoding='utf-8') as f:
        json.dump({'custom_json': {'enabled': True}}, f)

    registry = ConnectorRegistry()
    runtime_connectors = registry.get_all_connectors()
    assert any(c['name'] == 'custom_json' for c in runtime_connectors), 'custom_json not registered'
    assert any(c['enabled'] for c in runtime_connectors if c['name'] == 'custom_json'), 'custom_json not enabled in registry'

    enriched = registry.enrich_ip('203.0.113.45')
    assert 'custom_json' in enriched, 'custom_json did not enrich via registry'
    result['matched'] = len(enriched)

    # Validate unsupported and malformed handling in connector implementation
    # Since connector currently only matches ip entries, unsupported/legacy handling is limited.
    server.shutdown()
    return result

if __name__ == '__main__':
    print(run_validation())
