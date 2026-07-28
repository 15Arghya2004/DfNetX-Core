from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import os
os.environ['DATA_DIR']='tmp/runtime_verify'
from dfnetx_core.config.settings import get_settings
from dfnetx_core.storage.event_store import get_event_store
settings=get_settings(); settings.ensure_dirs()
db=get_event_store()
alerts=db.get_alerts(limit=5)
for a in alerts:
    print('ALERT:', a['alert_id'], a['rule_name'])
    import json
    try:
        p = json.loads(a['payload'])
    except Exception:
        p = a['payload']
    print('payload keys:', list(p.keys()))
    print('ml_predictions present:', 'ml_predictions' in p)
    print('mitre_enrichment present:', 'mitre_enrichment' in p)
    print('investigation present:', 'investigation' in p)
    print('---')
