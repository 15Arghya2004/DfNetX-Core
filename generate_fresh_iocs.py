"""
Generate fresh runtime alerts with all IOC types and test extraction.
"""
import sys, os, datetime, uuid
sys.path.insert(0, '/app')
from dfnetx_core.storage.event_store import get_event_store

store = get_event_store()

now = datetime.datetime.now(datetime.timezone.utc).isoformat()

alerts = [
    {
        "alert_id": f"alert-{uuid.uuid4().hex[:8]}",
        "rule_id": "rule-file-path-01",
        "rule_name": "Critical File Tampering Detected",
        "severity": "high",
        "risk_score": 85.0,
        "source_ip": "198.51.100.45",
        "affected_host": "prod-server-01",
        "source_type": "wazuh",
        "file": {"path": "/etc/cron.d/malware_persistence.sh"},
        "attack_story": {
            "summary": "Malicious file persistence dropped at /etc/cron.d/malware_persistence.sh",
            "technical_details": "File /etc/cron.d/malware_persistence.sh created by unauthorized process.",
            "risk_justification": "Risk score 85/100 calculated based on file location."
        }
    },
    {
        "alert_id": f"alert-{uuid.uuid4().hex[:8]}",
        "rule_id": "rule-c2-beacon-01",
        "rule_name": "Outbound C2 Communication Detected",
        "severity": "critical",
        "risk_score": 95.0,
        "source_ip": "203.0.113.195",
        "affected_host": "workstation-hr-04",
        "source_type": "suricata",
        "attack_story": {
            "summary": "Outbound connection to http://c2.evil-domain.org/stage2/payload.bin",
            "technical_details": "DNS resolution for malware-c2.net succeeded. Email phish from attacker@phish-domain.com.",
            "risk_justification": "Risk 95/100."
        },
        "process": {"hash_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}
    }
]

print("=== Injecting fresh alerts with IOCs ===")
for a in alerts:
    res = store.store_alert(a)
    print(f"Stored alert {a['alert_id']}: {res}")

print("\n=== Fetching updated IOC list from API / DB ===")
iocs = store.get_iocs(limit=100)
print(f"Total IOC count: {len(iocs)}")

print("\nRecent IOCs:")
for ioc in iocs[:20]:
    print(f"  ID: {ioc['id']:<4} | Type: {ioc['ioc_type']:<10} | Value: {ioc['value']!r:<45} | SrcIP: {ioc['source_ip']}")

