import json
import sqlite3
import time
from dfnetx_core.threat_engine.engine import DfNetXThreatEngine
from dfnetx_core.storage.event_store import get_event_store
from dfnetx_core.config.settings import get_settings
import requests

base='http://127.0.0.1:8000'
settings=get_settings()
engine=DfNetXThreatEngine()

# Build one event that should trigger a rule with MITRE mapping
raw_event={
    'timestamp':'2026-07-28T13:00:00Z',
    'event_type':'auth_failure',
    'severity':'high',
    'src_ip':'203.0.113.88',
    'dest_ip':'10.0.0.5',
    'source_type':'suricata',
    'threat':{'signature':'Failed login'},
    'payload':{'event_type':'auth_failure'}
}

alerts=engine.process_scef_event(raw_event)
print('BOUNDARY_1_THREAT_ENGINE_OUTPUT')
print('count=', len(alerts))
if alerts:
    a0=alerts[0]
    print('keys=', sorted(a0.keys()))
    print('mitre_fields=', {k: a0.get(k) for k in ['mitre_enrichment','mitre_mapping','mitre_data'] if k in a0})
    print('schema=', {k: type(a0.get(k)).__name__ for k in sorted(a0.keys())})
    print('full_obj=', json.dumps(a0, indent=2, default=str))

    # Boundary 2: before store_alert
    db=get_event_store()
    print('\nBOUNDARY_2_BEFORE_EVENTSTORE_STORE_ALERT')
    print('keys=', sorted(a0.keys()))
    print('mitre_fields=', {k: a0.get(k) for k in ['mitre_enrichment','mitre_mapping','mitre_data'] if k in a0})
    print('schema=', {k: type(a0.get(k)).__name__ for k in sorted(a0.keys())})

    # Boundary 3: inside store_alert (before persistence)
    print('\nBOUNDARY_3_INSIDE_EVENTSTORE_STORE_ALERT')
    mitre_payload = a0.get('mitre_enrichment') or a0.get('mitre_mapping') or []
    print('store_selected_mitre_payload=', mitre_payload)
    mitre_data = json.dumps(mitre_payload, default=str)
    print('store_serialized_mitre_data=', mitre_data)

    # Boundary 4: immediately before SQL insert (inspect exact values)
    print('\nBOUNDARY_4_BEFORE_SQL_INSERT')
    print('alert_id=', a0.get('alert_id'))
    print('mitre_payload_type=', type(mitre_payload).__name__)
    print('mitre_payload_len=', len(mitre_payload) if isinstance(mitre_payload, list) else 'n/a')
    print('mitre_payload_repr=', repr(mitre_payload))
    print('serialized_json=', mitre_data)

    # Persist it and read stored row
    db.store_alert(a0, source_type='suricata')

    conn=sqlite3.connect(settings.events_db)
    cur=conn.cursor()
    row=cur.execute('select alert_id, mitre_data, payload from alerts where alert_id=?', (a0.get('alert_id'),)).fetchone()
    conn.close()

    print('\nBOUNDARY_5_SQLITE_STORED_ROW')
    print('row_alert_id=', row[0])
    print('row_mitre_data=', row[1])
    payload=json.loads(row[2])
    print('row_payload_keys=', sorted(payload.keys()))
    print('row_payload_mitre_fields=', {k: payload.get(k) for k in ['mitre_enrichment','mitre_mapping','mitre_data'] if k in payload})

    # Dashboard query result
    print('\nBOUNDARY_6_DASHBOARD_QUERY_RESULT')
    r=requests.get(base+'/api/v1/dashboard/mitre', timeout=20)
    print('status=', r.status_code)
    print('body=', r.text)

    # Also inspect the exact store method contents by executing the same logic in-process
    print('\nBOUNDARY_3B_EVENTSTORE_SELECTION_LOGIC')
    print('selected_from_alert=', a0.get('mitre_enrichment') or a0.get('mitre_mapping') or [])
