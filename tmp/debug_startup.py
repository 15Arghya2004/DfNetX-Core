import os
import sys
import tempfile
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

os.environ.setdefault('DFNETX_AUTH_ENABLED', 'false')
tmp_dir = tempfile.mkdtemp(prefix='dfnetx_test_')
os.environ['DATA_DIR'] = tmp_dir
os.environ['CUSTOM_FEED_URL'] = 'http://127.0.0.1:12345'

from dfnetx_core.config.settings import get_settings
get_settings.cache_clear()
settings = get_settings()
print('DATA_DIR', settings.DATA_DIR)
print('EVENTS_DB', settings.events_db)
print('CUSTOM_FEED_URL', settings.CUSTOM_FEED_URL)

import main
print('main imported')
print('app lifespan', main.app.router.lifespan_context)
print('startup events', main.app.router.on_startup)
print('shutdown events', main.app.router.on_shutdown)

from fastapi.testclient import TestClient
with TestClient(main.app) as client:
    print('within client')
    print('state attr keys', list(main.app.state.__dict__.keys()))
    print('has engines', hasattr(main.app.state, 'engines'))
    print('state engines', getattr(main.app.state, 'engines', None))
    response = client.post('/api/v1/threat/events/ingest', json={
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
    print('status', response.status_code)
    print('text', response.text)

    from dfnetx_core.storage.event_store import get_event_store
    store = get_event_store()
    print('db path', store.db_path)
    conn = store._connect()
    print('raw_events columns', [row[1] for row in conn.execute('PRAGMA table_info(raw_events)').fetchall()])
    print('raw_events count', conn.execute('SELECT COUNT(*) FROM raw_events').fetchone()[0])
    print('raw_events rows', conn.execute('SELECT id, src_ip, source, event_type, timestamp, payload FROM raw_events').fetchall())
    conn.close()

print('after client state engines', hasattr(main.app.state, 'engines'))
print('state keys final', list(main.app.state.__dict__.keys()))
