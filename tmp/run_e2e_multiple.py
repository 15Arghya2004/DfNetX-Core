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

suricata_events = [
    {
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
    },
    {
        "timestamp": "2026-07-27T12:01:00.000Z",
        "event_type": "alert",
        "src_ip": "172.16.0.50",
        "dest_ip": "10.0.0.6",
        "src_port": 5555,
        "dest_port": 80,
        "proto": "TCP",
        "severity": "high",
        "source_type": "suricata",
        "connector": "suricata",
        "alert": {
            "signature": "ET POLICY Suspicious HTTP User-Agent",
            "signature_id": 2019001,
            "category": "Policy Violation",
            "severity": 2,
        },
        "source": {"ip": "172.16.0.50"},
        "destination": {"ip": "10.0.0.6"},
    }
]

wazuh_events = [
    {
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
    },
    {
        "timestamp": "2026-06-22T12:06:00.000000+0000",
        "rule": {
            "id": "9001",
            "level": 8,
            "description": "Process created: mimikatz.exe",
            "groups": ["sysmon", "process_create"],
        },
        "agent": {
            "id": "002",
            "name": "db-server",
            "ip": "10.0.0.6"
        },
        "data": {
            "win": {
                "eventdata": {
                    "image": "C:\\Windows\\system32\\mimikatz.exe",
                    "processId": "1234",
                    "commandLine": "C:\\Windows\\system32\\mimikatz.exe sekurlsa::logonpasswords",
                    "parentProcessId": "1000",
                    "parentImage": "C:\\Windows\\system32\\cmd.exe",
                    "user": "Administrator"
                }
            }
        }
    }
]

print('Processing multiple Suricata events...')
matched_s = 0
for ev in suricata_events:
    alerts = engine.process_scef_event(ev)
    print(' Suricata event', ev['src_ip'], 'matched', len(alerts))
    matched_s += len(alerts)
    for a in alerts:
        store.store_alert(a, source_type=a.get('source_type','suricata'))

print('Processing multiple Wazuh events...')
matched_w = 0
for ev in wazuh_events:
    alerts = engine.process_scef_event(ev)
    print(' Wazuh event', ev.get('agent', {}).get('name'), 'matched', len(alerts))
    matched_w += len(alerts)
    for a in alerts:
        store.store_alert(a, source_type=a.get('source_type','wazuh'))

print('Total Suricata alerts:', matched_s)
print('Total Wazuh alerts:', matched_w)

# store and print summary
for a in store.get_alerts(limit=100):
    print('Stored alert:', a['alert_id'], a['rule_id'], a['rule_name'], a['source_ip'], a['severity'])

print('Metrics:', store.get_metrics())
print('MITRE hits:', store.get_mitre_hits())
print('IOCs:', store.get_iocs(limit=100))
print('Top attackers:', store.get_top_attackers())
print('Done')
