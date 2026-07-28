import os
import tempfile
import json
import sqlite3
from dfnetx_core.event_bus.bus import init_bus, EventPublisher
from dfnetx_core.response_engine.soar_engine import get_soar_engine
from dfnetx_core.storage.event_store import EventStore
from dfnetx_core.ml_engine.engine import get_ml_engine

tmpdir = tempfile.mkdtemp(prefix='dfnetx_test_')
bus_db = os.path.join(tmpdir, 'event_bus.db')
init_bus(bus_db)

engine = get_soar_engine()
alert = {'alert_id': 'A1', 'source_ip': '10.0.0.1', 'severity': 'high', 'source_type': 'suricata', 'rule_name': 'test-rule'}
res = engine.execute_action('create_incident', 'Unknown', incident_id='INC-1', payload=alert)
print('soar_result:', res)

conn = sqlite3.connect(bus_db)
rows = conn.execute('SELECT topic, payload FROM events WHERE topic=?', ('alerts.generated',)).fetchall()
conn.close()
print('events_count:', len(rows))
print('event_payload:', json.loads(rows[0][1]) if rows else None)

es_db = os.path.join(tmpdir, 'events.db')
store = EventStore(db_path=es_db)
ok = store.store_investigation('INC-1', 'summary', 'evidence', source_ip='10.0.0.1', severity='high')
print('store_ok:', ok)
print('investigations:', store.get_investigations())
ok2 = store.store_investigation('INC-1', 'summary2', 'evidence2', source_ip='10.0.0.1', severity='critical')
print('store_ok2:', ok2)
print('investigations2:', store.get_investigations())

ml = get_ml_engine()
active = ml.manager.get_active_model()
print('ml_active_version:', ml.manager.get_active_version(), 'active_present:', active is not None)
print('ml_keys:', list(active.keys()) if active else None)