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

os.environ.setdefault("DFNETX_AUTH_ENABLED", "false")

from fastapi.testclient import TestClient
from dfnetx_core.config.settings import get_settings
from dfnetx_core.connector_framework.connectors.custom_json import CustomJSONConnector
from dfnetx_core.connector_framework.registry import ConnectorRegistry
from dfnetx_core.storage.event_store import get_event_store

class SampleHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()
        self.wfile.write(json.dumps([]).encode('utf-8'))
    def log_message(self, format, *args):
        pass

server = socketserver.TCPServer(('127.0.0.1', 0), SampleHandler)
port = server.server_address[1]
threading.Thread(target=server.serve_forever, daemon=True).start()

print('feed_url', f'http://127.0.0.1:{port}')

TMP = tempfile.mkdtemp(prefix='dfnetx_test_')
os.environ['DATA_DIR'] = TMP
os.environ['CUSTOM_FEED_URL'] = f'http://127.0.0.1:{port}'
get_settings.cache_clear()
settings = get_settings()
print('DATA_DIR', settings.DATA_DIR)
print('events_db', settings.events_db)
print('CUSTOM_FEED_URL', settings.CUSTOM_FEED_URL)

app_module = importlib.import_module('main')
app = app_module.app

from dfnetx_core.storage.event_store import get_event_store as get_store
print('get_event_store', get_store())
print('db exists before client', os.path.exists(settings.events_db))
if os.path.exists(settings.events_db):
    conn = get_store()._connect()
    print('schema before client', [row[1] for row in conn.execute('PRAGMA table_info(raw_events)').fetchall()])
    conn.close()

with TestClient(app) as client:
    print('within client')
    conn = get_store()._connect()
    print('schema inside client', [row[1] for row in conn.execute('PRAGMA table_info(raw_events)').fetchall()])
    conn.close()
    r = client.post('/api/v1/threat/events/ingest', json={'event': {'timestamp': '2026-07-28T12:00:00Z', 'event_type': 'alert', 'src_ip': '203.0.113.45', 'dest_ip': '198.51.100.1', 'severity': 'high', 'source_type': 'suricata', 'alert': {'signature': 'Test Attack', 'severity': 1}}})
    print('status', r.status_code)
    print('text', r.text)
    conn = get_store()._connect()
    print('schema after ingest', [row[1] for row in conn.execute('PRAGMA table_info(raw_events)').fetchall()])
    print('count', conn.execute('SELECT COUNT(*) FROM raw_events').fetchone()[0])
    conn.close()

server.shutdown()
