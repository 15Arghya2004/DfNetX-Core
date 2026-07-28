import os
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

base = Path("tmp/runtime_verify")
if base.exists():
    shutil.rmtree(base)
base.mkdir(parents=True, exist_ok=True)

workspace_root = Path(__file__).resolve().parents[1]
source_rules = workspace_root / "data" / "rule-repository"
if source_rules.exists():
    shutil.copytree(source_rules, base / "rule-repository")

os.environ["DATA_DIR"] = str(base.resolve())
os.environ["LOG_LEVEL"] = "INFO"

from dfnetx_core.config.settings import get_settings
from dfnetx_core.threat_engine.engine import DfNetXThreatEngine
from dfnetx_core.storage.event_store import get_event_store
from dfnetx_core.event_bus.bus import init_bus

settings = get_settings()
settings.ensure_dirs()
init_bus(settings.event_bus_db)
engine = DfNetXThreatEngine()
db = get_event_store()
raw_wazuh_event = {
    "timestamp": "2026-06-22T12:05:00.000000+0000",
    "rule": {
        "id": "5716",
        "level": 10,
        "description": "sshd: authentication failed from IP 10.0.0.99",
        "groups": ["syslog", "sshd", "authentication_failed"],
        "pci_dss": ["10.2.4", "10.2.5"]
    },
    "agent": {
        "id": "001",
        "name": "web-server",
        "ip": "10.0.0.5"
    },
    "data": {
        "srcip": "10.0.0.99",
        "dstuser": "root"
    }
}
def wrapper(raw):
    from dfnetx_core.storage.event_store import EventStore
    print('process_scef_event connector detection:')
    connector = raw.get('connector') or raw.get('source_type') or ('wazuh' if 'rule' in raw and isinstance(raw['rule'], dict) else None)
    print('  connector:', connector)
    return engine.process_scef_event(raw)

alerts = wrapper(raw_wazuh_event)
print('alerts returned:', alerts)

# directly inspect source_name resolution in store_event
from dfnetx_core.storage.event_store import EventStore as ES
es = db
print('store_event direct source test:', es.store_event(raw_wazuh_event, source='wazuh'))
conn = db._connect()
rows = conn.execute('SELECT id, event_hash, source, event_type, src_ip, dest_ip, severity, timestamp, payload FROM raw_events').fetchall()
print('raw_events count', len(rows))
for row in rows:
    d = dict(row)
    print(d)
    try:
        import json
        payload = json.loads(d['payload'])
    except Exception as e:
        payload = d['payload']
    print('  payload keys', type(payload), payload if isinstance(payload, dict) else str(payload)[:200])
conn.close()
