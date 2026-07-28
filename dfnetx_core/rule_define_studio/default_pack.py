"""
dfnetx_core/rule_define_studio/default_pack.py
Default Detection Content Pack.
"""
import os
import json
import logging
from typing import List

logger = logging.getLogger("dfnetx.default_pack")

def _make_rule(rid, name, tactic, tech, cat, field_or_cond, op=None, val=None, sev="medium", version="2"):
    if isinstance(field_or_cond, dict):
        conds = field_or_cond
        severity = op if op else sev
        ver = val if val else version
    else:
        conds = {"all": [{"field": field_or_cond, "operator": op, "value": val}]}
        severity = sev
        ver = version

    return {
        "rule_id": rid,
        "rule_name": name,
        "description": f"Detects {name}",
        "category": cat,
        "severity": severity,
        "confidence": 85,
        "base_risk_score": 75 if severity in ("high", "critical") else 50,
        "version": str(ver),
        "mitre_mapping": [{"tactic": tactic, "technique_id": tech}],
        "conditions": conds,
        "recommended_actions": [{"step": 1, "action": "Investigate immediately."}]
    }

DEFAULT_RULES = [
    _make_rule("00000000-0000-4000-8000-000000000001", "Brute Force Authentication", "Credential Access", "T1110", "Authentication", "event_type", "equals", "auth_failure", "high", "1"),
    _make_rule("00000000-0000-4000-8000-000000000002", "Network Port Scan", "Discovery", "T1046", "Reconnaissance", "event_type", "equals", "connection_attempt", "medium", "1"),
    _make_rule("00000000-0000-4000-8000-000000000003", "DNS Tunneling Detection", "Command and Control", "T1071", "C2", "network.dns_query_length", "greater_than", 150, "high", "1"),
    _make_rule("00000000-0000-4000-8000-000000000004", "C2 Beaconing Activity", "Command and Control", "T1071", "C2", "event_type", "equals", "outbound_connection", "high", "1"),
    _make_rule("00000000-0000-4000-8000-000000000005", "Suspicious PowerShell Execution", "Execution", "T1059", "Execution", "process.command_line", "contains", "-EncodedCommand", "high", "1"),
    _make_rule("00000000-0000-4000-8000-000000000006", "Ransomware File Extension", "Impact", "T1486", "Ransomware", "file.name", "contains", ".encrypted", "critical", "1"),
    _make_rule("00000000-0000-4000-8000-000000000007", "Large Data Exfiltration", "Exfiltration", "T1048", "Exfiltration", "network.bytes_out", "greater_than", 500000000, "high", "1"),
    _make_rule("00000000-0000-4000-8000-000000000008", "Privilege Escalation Attempt", "Privilege Escalation", "T1068", "Privilege Escalation", "process.name", "equals", "whoami.exe", "medium", "1"),
    _make_rule("00000000-0000-4000-8000-000000000009", "Lateral Movement via SMB", "Lateral Movement", "T1021", "Lateral Movement", "destination.port", "equals", 445, "medium", "1"),
    _make_rule("00000000-0000-4000-8000-00000000000a", "Credential Dumping", "Credential Access", "T1003", "Credential Access", "process.name", "equals", "mimikatz.exe", "critical", "1"),
    
    # 10 More original rules
    _make_rule("00000000-0000-4000-8000-000000000011", "Suspicious Bash History Deletion", "Defense Evasion", "T1070", "Defense Evasion", "process.command_line", "contains", "rm ~/.bash_history", "high", "1"),
    _make_rule("00000000-0000-4000-8000-000000000012", "Scheduled Task Creation", "Persistence", "T1053", "Persistence", "process.name", "equals", "schtasks.exe", "medium", "1"),
    _make_rule("00000000-0000-4000-8000-000000000013", "Registry Run Keys", "Persistence", "T1547", "Persistence", "process.command_line", "contains", "CurrentVersion\\Run", "high", "1"),
    _make_rule("00000000-0000-4000-8000-000000000014", "Tor Network Connection", "Command and Control", "T1090", "C2", "destination.ti_enrichment.source", "equals", "tor_exit_node", "high", "1"),
    _make_rule("00000000-0000-4000-8000-000000000015", "Log Clearing", "Defense Evasion", "T1070", "Defense Evasion", "process.command_line", "contains", "wevtutil cl", "high", "1"),
    _make_rule("00000000-0000-4000-8000-000000000016", "WMI Execution", "Execution", "T1047", "Execution", "process.name", "equals", "wmic.exe", "medium", "1"),
    _make_rule("00000000-0000-4000-8000-000000000017", "Data Staging", "Collection", "T1074", "Collection", "process.command_line", "contains", "tar -czf", "medium", "1"),
    _make_rule("00000000-0000-4000-8000-000000000018", "RDP Abuse", "Lateral Movement", "T1021", "Lateral Movement", "destination.port", "equals", 3389, "medium", "1"),
    _make_rule("00000000-0000-4000-8000-000000000019", "Kerberoasting", "Credential Access", "T1558", "Credential Access", "event_type", "equals", "ticket_request", "high", "1"),
    _make_rule("00000000-0000-4000-8000-000000000020", "Suspicious Download", "Initial Access", "T1189", "Initial Access", "process.command_line", "contains", "Invoke-WebRequest", "medium", "1"),
    _make_rule("00000000-0000-4000-8000-000000000021", "LSASS Memory Dump", "Credential Access", "T1003", "Credential Access", "process.command_line", "contains", "procdump", "critical", "1"),

    # Native Suricata & Wazuh Telemetry High-Precision Contextual Detection Rules (Version 2)
    _make_rule(
        "00000000-0000-4000-8000-000000000022",
        "Suricata Web Application Attack",
        "Initial Access", "T1190", "Web Attack",
        {
            "all": [{"field": "event_type", "operator": "equals", "value": "http"}],
            "any": [
                {"field": "http.uri", "operator": "contains", "value": "vulnerabilities"},
                {"field": "http.uri", "operator": "contains", "value": "<script>"},
                {"field": "http.uri", "operator": "contains", "value": "select"},
                {"field": "http.uri", "operator": "contains", "value": "exec"},
                {"field": "http.uri", "operator": "contains", "value": "' or '"},
                {"field": "http.uri", "operator": "contains", "value": "/bin/"}
            ]
        },
        sev="high", version="2"
    ),
    _make_rule(
        "00000000-0000-4000-8000-000000000023",
        "Suricata NIDS Signature Alert",
        "Initial Access", "T1190", "Network IDS",
        {
            "all": [
                {"field": "event_type", "operator": "equals", "value": "alert"},
                {"field": "threat.signature", "operator": "exists", "value": ""}
            ]
        },
        sev="high", version="2"
    ),
    _make_rule(
        "00000000-0000-4000-8000-000000000024",
        "Suricata Network Scanner Detection",
        "Discovery", "T1046", "Reconnaissance",
        {
            "all": [{"field": "event_type", "operator": "equals", "value": "http"}],
            "any": [
                {"field": "http.user_agent", "operator": "contains", "value": "nmap"},
                {"field": "http.user_agent", "operator": "contains", "value": "nikto"},
                {"field": "http.user_agent", "operator": "contains", "value": "sqlmap"},
                {"field": "http.user_agent", "operator": "contains", "value": "masscan"},
                {"field": "http.user_agent", "operator": "contains", "value": "gobuster"}
            ]
        },
        sev="medium", version="2"
    ),
    _make_rule(
        "00000000-0000-4000-8000-000000000025",
        "Wazuh High-Level Security Alert",
        "Execution", "T1059", "Host EDR",
        {
            "all": [
                {"field": "event_type", "operator": "equals", "value": "wazuh_alert"},
                {"field": "rule.level", "operator": "greater_than", "value": 5}
            ]
        },
        sev="high", version="2"
    ),
    _make_rule(
        "00000000-0000-4000-8000-000000000026",
        "Wazuh Rootcheck Anomaly",
        "Defense Evasion", "T1070", "Rootcheck",
        {
            "all": [{"field": "event_type", "operator": "equals", "value": "wazuh_alert"}],
            "any": [
                {"field": "decoder", "operator": "equals", "value": "rootcheck"},
                {"field": "rule.groups", "operator": "contains", "value": "rootcheck"},
                {"field": "rule.groups", "operator": "contains", "value": "syscheck"}
            ]
        },
        sev="high", version="2"
    ),
    _make_rule(
        "00000000-0000-4000-8000-000000000027",
        "Suricata Network Anomaly Detection",
        "Defense Evasion", "T1001", "Anomaly",
        {
            "all": [
                {"field": "event_type", "operator": "equals", "value": "anomaly"},
                {"field": "severity", "operator": "in_list", "value": ["medium", "high", "critical", "1", "2"]}
            ]
        },
        sev="medium", version="2"
    ),
    _make_rule(
        "00000000-0000-4000-8000-000000000028",
        "Suricata Executable File Inspection",
        "Collection", "T1005", "File Info",
        {
            "all": [{"field": "event_type", "operator": "equals", "value": "fileinfo"}],
            "any": [
                {"field": "file.name", "operator": "ends_with", "value": ".exe"},
                {"field": "file.name", "operator": "ends_with", "value": ".dll"},
                {"field": "file.name", "operator": "ends_with", "value": ".sh"},
                {"field": "file.name", "operator": "ends_with", "value": ".elf"},
                {"field": "file.name", "operator": "ends_with", "value": ".bat"},
                {"field": "file.name", "operator": "ends_with", "value": ".ps1"}
            ]
        },
        sev="medium", version="2"
    ),
]

def ensure_default_pack(rules_dir: str):
    """Loads default rules into the rules directory using version-aware synchronization."""
    os.makedirs(rules_dir, exist_ok=True)
    count = 0
    for rule in DEFAULT_RULES:
        rule_id = rule["rule_id"]
        path = os.path.join(rules_dir, f"{rule_id}.json")
        new_version = int(rule.get("version", 1))

        if os.path.exists(path):
            try:
                with open(path, "r") as f:
                    existing = json.load(f)
                existing_version = int(existing.get("version", 1))
                if existing_version >= new_version:
                    continue
            except Exception as e:
                logger.warning(f"Could not read existing rule version for {rule_id}: {e}")

        with open(path, "w") as f:
            json.dump(rule, f, indent=4)
        count += 1

    if count > 0:
        logger.info(f"Loaded/Updated {count} version-aware default detections into {rules_dir}")

