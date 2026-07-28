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
os.environ["LOG_LEVEL"] = "DEBUG"

from dfnetx_core.config.settings import get_settings
from dfnetx_core.threat_engine.engine import DfNetXThreatEngine
from dfnetx_core.storage.event_store import get_event_store

settings = get_settings()
settings.ensure_dirs()

engine = DfNetXThreatEngine()
store = get_event_store()

raw_event = {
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

print('Calling process_scef_event...')
alerts = engine.process_scef_event(raw_event)
print('Matched alerts count:', len(alerts))
for a in alerts:
    print('Alert preview:', {k: a.get(k) for k in ('alert_id','rule_id','rule_name','source_ip','severity','risk_score')})
    ok = store.store_alert(a, source_type='suricata')
    print('store_alert returned', ok)

print('DB alerts now:', store.get_alerts(limit=10, offset=0))
print('IOC rows:', store.get_iocs(limit=10))
print('Metrics:', store.get_metrics())
