import os
import shutil
import sys
import time
from pathlib import Path

# Add project root to Python path so dfnetx_core imports resolve
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

# Isolated runtime directory
base = Path("tmp/runtime_verify")
if base.exists():
    shutil.rmtree(base)
base.mkdir(parents=True, exist_ok=True)

# Copy rule repository from workspace data into the isolated runtime data directory
workspace_root = Path(__file__).resolve().parents[1]
source_rules = workspace_root / "data" / "rule-repository"
target_rules = base / "rule-repository"
if source_rules.exists():
    shutil.copytree(source_rules, target_rules)

os.environ["DATA_DIR"] = str(base.resolve())
os.environ["LOG_LEVEL"] = "INFO"

from dfnetx_core.config.settings import get_settings
from dfnetx_core.event_bus.bus import init_bus, EventPublisher
from dfnetx_core.threat_engine.engine import DfNetXThreatEngine
from dfnetx_core.prediction_engine.engine import PredictionEngine
from dfnetx_core.investigation_engine.engine import InvestigationStudioEngine
from dfnetx_core.threat_engine.correlation.correlation_engine import get_correlation_engine
from dfnetx_core.storage.event_store import get_event_store
from dfnetx_core.event_bus.subscribers import init_subscribers
from dfnetx_core.response_engine.soar_engine import get_soar_engine
from dfnetx_core.event_bus.worker import start_ingestion_worker, stop_ingestion_worker
from dfnetx_core.prediction_engine.storage.prediction_store import PredictionStore

settings = get_settings()
settings.ensure_dirs()

init_bus(settings.event_bus_db)
engine = DfNetXThreatEngine()
pred = PredictionEngine()
inv = InvestigationStudioEngine()
event_store = get_event_store()
correlation = get_correlation_engine()

class Engines:
    pass

engines = Engines()
engines.correlation = correlation
engines.prediction = pred
engines.investigation = inv
engines.event_store = event_store
init_subscribers(engines)
get_soar_engine()

worker = start_ingestion_worker(engine)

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

publisher = EventPublisher()
publish_ok = publisher.publish("events.ingested", raw_event)
print("publish_ok", publish_ok)

metrics = {}
for _ in range(30):
    time.sleep(0.5)
    metrics = event_store.get_metrics()
    if metrics.get("total_events", 0) >= 1:
        break

print("metrics", metrics)
print("raw_events", event_store.get_events(limit=10, offset=0, source="suricata"))
print("alerts", event_store.get_alerts(limit=10, offset=0))
print("iocs", event_store.get_iocs(limit=20))
print("top_attackers", event_store.get_top_attackers(limit=20))
print("mitre_hits", event_store.get_mitre_hits())
print("incidents", event_store.get_incidents(limit=10))
print("investigations", event_store.get_investigations(limit=10))
print("predictions", PredictionStore(db_path=settings.predictions_db).get_all(limit=20))

stop_ingestion_worker()
print("done")
