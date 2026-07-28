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
from dfnetx_core.threat_engine.rdf_runtime.rdf_executor import RDFExecutor

settings = get_settings()
settings.ensure_dirs()
engine = DfNetXThreatEngine()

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

canon = engine.normalizer.normalize(raw_event)
canon_dict = canon.dict()
print('detected source:', engine.normalizer.detect_source(raw_event))
print('canonical event type:', canon.event_type)
print('canonical severity:', canon.severity)
print('canonical source.ip:', canon.source.ip)
print('canonical dest.ip:', canon.destination.ip)
print('canonical threat.signature:', canon.threat.signature)
print('canonical threat.category:', canon.threat.category)

rules = engine.registry.get_all_rules()
print('loaded rules count:', len(rules))
print('first 5 rule ids:', [r.get('rule_id') or r.get('metadata', {}).get('id') for r in rules[:5]])
print('first 5 rule names:', [r.get('rule_name') for r in rules[:5]])
print('---')

executor = RDFExecutor(engine.threshold_engine, engine.sequence_engine, engine.attack_chain_engine)
for idx, rule in enumerate(rules[:30]):
    result = executor.evaluate_signature_rule(canon_dict, rule)
    if result:
        print('MATCH rule idx', idx, rule.get('rule_id'), rule.get('rule_name'))
        print('  conditions:', rule.get('conditions') or rule.get('detection'))
        break
else:
    print('NO rule matched in first 30 rules')

# print relevant aliases and field values
from dfnetx_core.threat_engine.detection.matcher import EventMatcher
matcher = EventMatcher()
for field in ['alert.signature','alert.category','threat.signature','threat.category','src_ip','dest_ip','source.ip','destination.ip']:
    print(field, '->', matcher.get_field_value(canon_dict, field))
