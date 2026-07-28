import importlib
import os
import sys
import tempfile
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

os.environ.setdefault("DFNETX_AUTH_ENABLED", "false")
tmp_dir = tempfile.mkdtemp(prefix="dfnetx_test_")
os.environ["DATA_DIR"] = tmp_dir
os.environ["CUSTOM_FEED_URL"] = ""
from dfnetx_core.config.settings import get_settings
get_settings.cache_clear()
settings = get_settings()
print('after env set DATA_DIR', settings.DATA_DIR)
print('CUSTOM_FEED_URL initial', settings.CUSTOM_FEED_URL)

app_module = importlib.import_module("main")
fastapi_app = app_module.app

server_port = 12345
print('before feed url set')
os.environ["CUSTOM_FEED_URL"] = f"http://127.0.0.1:{server_port}"
get_settings.cache_clear()
settings = get_settings()
print('CUSTOM_FEED_URL after set', settings.CUSTOM_FEED_URL)

from fastapi.testclient import TestClient
with TestClient(fastapi_app) as client:
    from dfnetx_core.storage.event_store import get_event_store
    store = get_event_store()
    print('store db path', store.db_path)
    conn = store._connect()
    print('schema start', [row[1] for row in conn.execute('PRAGMA table_info(raw_events)').fetchall()])
    conn.close()
    r = client.post('/api/v1/threat/events/ingest', json={
        'event': {
            'timestamp': '2026-07-28T12:00:00Z',
            'event_type': 'alert',
            'src_ip': '203.0.113.45',
            'dest_ip': '198.51.100.1',
            'severity': 'high',
            'source_type': 'suricata',
            'alert': {'signature': 'Test Attack', 'severity': 1}
        }
    })
    print('status', r.status_code)
    print('text', r.text)
    from dfnetx_core.storage.event_store import get_event_store as get_store2
    store2 = get_store2()
    print('store2 db path', store2.db_path)
    conn = store2._connect()
    print('schema after', [row[1] for row in conn.execute('PRAGMA table_info(raw_events)').fetchall()])
    print('count', conn.execute('SELECT COUNT(*) FROM raw_events').fetchone()[0])
    print('rows', conn.execute('SELECT id, src_ip, source, event_type, timestamp FROM raw_events').fetchall())
    conn.close()
