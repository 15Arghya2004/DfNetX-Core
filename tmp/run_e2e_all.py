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
store = get_event_store()

suricata_event = {
    "timestamp": "2026-07-27T12:00:00.000Z",
    "event_type": "alert",
    "src_ip": "192.168.1.100",
    "dest_ip": "10.0.0.5",
    "src_port": 12345,
    "dest_port": 443,
    "proto": "TCP",
    "severity": "critical",
    "source_type": "suricata",
    "connector": "suricata",
    "alert": {
        "signature": "ET MALWARE Meterpreter Reverse Shell",
        "signature_id": 2019284,
        "category": "A Network Trojan was Detected",
        "severity": 1,
    },
    "source": {"ip": "192.168.1.100"},
    "destination": {"ip": "10.0.0.5"},
}

wazuh_event = {
    "timestamp": "2026-06-22T12:05:00.000000+0000",
    "rule": {
        "id": "5716",
        "level": 10,
        "description": "sshd: authentication failed from IP 10.0.0.99",
        "groups": ["syslog", "sshd", "authentication_failed"],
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

print('Processing Suricata event...')
alerts_s = engine.process_scef_event(suricata_event)
print('Suricata matched alerts:', len(alerts_s))

print('Processing Wazuh event...')
alerts_w = engine.process_scef_event(wazuh_event)
print('Wazuh matched alerts:', len(alerts_w))

print('Storing any returned alerts...')
for a in alerts_s + alerts_w:
    store.store_alert(a, source_type=a.get('source_type','unknown'))

print('\n=== Metrics ===')
print(store.get_metrics())
print('\n=== Alerts ===')
for a in store.get_alerts(limit=50):
    print(a['alert_id'], a['rule_id'], a['rule_name'], a['source_ip'], a['severity'])

print('\n=== IOCs ===')
print(store.get_iocs(limit=50))

print('\n=== Top Attackers ===')
print(store.get_top_attackers(limit=50))

print('\n=== MITRE Hits ===')
print(store.get_mitre_hits())

print('\nDone')
