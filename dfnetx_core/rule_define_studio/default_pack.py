"""
dfnetx_core/rule_define_studio/default_pack.py
Default Detection Content Pack.
"""
import os
import json
import logging
from typing import List

logger = logging.getLogger("dfnetx.default_pack")

def _make_rule(rid, name, tactic, tech, cat, field_or_cond, op=None, val=None, sev="medium", version="2", **extra):
    """Build a default rule.

    ``field_or_cond`` is either a field name (with ``op``/``val``) or a full
    conditions dict; in the latter form ``op`` is the severity and ``val`` the
    version (legacy positional convention). Extra keyword arguments (``mode``,
    ``thresholds``) are added to the rule as-is.
    """
    if isinstance(field_or_cond, dict):
        conds = field_or_cond
        severity = op if op else sev
        ver = val if val else version
    else:
        conds = {"all": [{"field": field_or_cond, "operator": op, "value": val}]}
        severity = sev
        ver = version

    rule = {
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
    rule.update(extra)
    return rule


def _cond(field, operator, value=""):
    return {"field": field, "operator": operator, "value": value}


def _dedup(group_by, seconds):
    """count=1 + cooldown: alert on the first match per key, then stay quiet for ``seconds``."""
    return {"aggregation": "count", "count": 1, "time_window_seconds": seconds,
            "group_by": group_by, "suppress_seconds": seconds}


# Event types that represent a network connection/flow across the supported collectors.
_CONN_TYPES = ["flow", "connection_attempt", "outbound_connection", "network_connection", "sysmon_event_3", "zeek_conn"]
_AUTH_FAILURE = {"any": [
    _cond("event_type", "in", ["auth_failure", "authentication_failure", "logon_failure"]),
    _cond("raw_event.rule.groups", "contains", "authentication_failed"),
]}
_HOST = ["source.hostname", "source.ip"]
_DISCOVERY_TOOLS = ["whoami", "whoami.exe", "net", "net.exe", "net1.exe", "nltest", "nltest.exe", "systeminfo",
                    "systeminfo.exe", "ipconfig", "ipconfig.exe", "quser", "quser.exe", "tasklist", "tasklist.exe"]
# Keyword boundaries for URIs: \b fails after URL-encoded separators such as "%20UNION"
# ("0U" is not a word boundary), so require "no adjacent letter" instead (regexes are case-insensitive).
_W, _NW = r"(?<![a-z])", r"(?![a-z])"
# PowerShell accepts any unambiguous prefix of -EncodedCommand (and the -ec alias), with - or /.
_PS_ENCODED = r"(^|\s)[-/](e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s+\S{8,}"

# Version history: "1"/"2" = original content; "3" = stateful rewrite (finding C2):
# thresholds/windows/cooldowns, broad alert/wazuh_alert matches removed, rule 04
# split into 04 + 29, rule 08 remapped to Discovery (T1033), new rule 30.
# Any change to a rule below MUST bump its version, or existing installs keep the
# old file (ensure_default_pack only overwrites lower versions).
DEFAULT_RULES = [
    # >=5 failures per source->target within 5 min (rule 30 covers slow attempts)
    _make_rule("00000000-0000-4000-8000-000000000001", "Brute Force Authentication", "Credential Access", "T1110", "Authentication",
               _AUTH_FAILURE, "high", "3",
               thresholds={"aggregation": "count", "count": 5, "time_window_seconds": 300,
                           "group_by": ["source.ip", "destination.ip"], "suppress_seconds": 900}),
    # vertical scan: >=15 distinct destination ports, one source->one target, 60 s
    _make_rule("00000000-0000-4000-8000-000000000002", "Network Port Scan", "Discovery", "T1046", "Reconnaissance",
               {"all": [_cond("event_type", "in", _CONN_TYPES)]}, "medium", "3",
               thresholds={"aggregation": "distinct_count", "unique_values_for": "destination.port", "count": 15,
                           "time_window_seconds": 60, "group_by": ["source.ip", "destination.ip"], "suppress_seconds": 600}),
    # unchanged: network.dns_query_length is not populated by any normalizer (see docs/DETECTION_ENGINE.md)
    _make_rule("00000000-0000-4000-8000-000000000003", "DNS Tunneling Detection", "Command and Control", "T1071", "C2", "network.dns_query_length", "greater_than", 150, "high", "1"),
    # periodic connections per src/dst/port within 1 h; IDS signature half moved to rule 29
    _make_rule("00000000-0000-4000-8000-000000000004", "C2 Beaconing Activity", "Command and Control", "T1071", "C2",
               {"all": [_cond("event_type", "in", _CONN_TYPES + ["tls"])]}, "high", "3",
               thresholds={"aggregation": "periodicity", "count": 8, "time_window_seconds": 3600,
                           "group_by": ["source.ip", "destination.ip", "destination.port"], "suppress_seconds": 3600,
                           "periodicity": {"min_events": 8, "max_cv": 0.15, "min_interval_seconds": 10,
                                           "relaxed": {"min_events": 20, "max_cv": 0.35}}}),
    # all -EncodedCommand abbreviations; de-duplicated per host and command line
    _make_rule("00000000-0000-4000-8000-000000000005", "Suspicious PowerShell Execution", "Execution", "T1059", "Execution",
               {"all": [_cond("process.command_line", "regex_match", r"powershell|pwsh")],
                "any": [_cond("process.command_line", "contains", "-EncodedCommand"),
                        _cond("process.command_line", "regex_match", _PS_ENCODED)]}, "high", "3",
               thresholds=_dedup(_HOST + ["process.command_line"], 600)),
    # >=10 files renamed to a ransomware extension on one host within 60 s
    _make_rule("00000000-0000-4000-8000-000000000006", "Ransomware File Extension", "Impact", "T1486", "Ransomware",
               {"all": [_cond("file.name", "contains", ".encrypted")]}, "critical", "3",
               thresholds={"aggregation": "count", "count": 10, "time_window_seconds": 60,
                           "group_by": _HOST, "suppress_seconds": 1800}),
    # >=500 MB out per source->destination within 1 h (chunked exfiltration included)
    _make_rule("00000000-0000-4000-8000-000000000007", "Large Data Exfiltration", "Exfiltration", "T1048", "Exfiltration",
               {"all": [_cond("network.bytes_out", "greater_than", 0)]}, "high", "3",
               thresholds={"aggregation": "sum", "sum_field": "network.bytes_out", "count": 500000000,
                           "time_window_seconds": 3600, "group_by": ["source.ip", "destination.ip"],
                           "suppress_seconds": 3600}),
    # was "Privilege Escalation Attempt" (whoami.exe, T1068): whoami is Discovery
    _make_rule("00000000-0000-4000-8000-000000000008", "Discovery Command Burst", "Discovery", "T1033", "Discovery",
               {"all": [_cond("process.name", "in", _DISCOVERY_TOOLS)]}, "medium", "3",
               thresholds={"aggregation": "distinct_count", "unique_values_for": "process.name", "count": 3,
                           "time_window_seconds": 300, "group_by": _HOST + ["user.name"], "suppress_seconds": 1800}),
    # SMB fan-out: one source to >=10 distinct hosts on 445 within 5 min
    _make_rule("00000000-0000-4000-8000-000000000009", "Lateral Movement via SMB", "Lateral Movement", "T1021", "Lateral Movement",
               {"all": [_cond("destination.port", "equals", 445), _cond("event_type", "in", _CONN_TYPES)]}, "medium", "3",
               thresholds={"aggregation": "distinct_count", "unique_values_for": "destination.ip", "count": 10,
                           "time_window_seconds": 300, "group_by": ["source.ip"], "suppress_seconds": 1800}),
    _make_rule("00000000-0000-4000-8000-00000000000a", "Credential Dumping", "Credential Access", "T1003", "Credential Access",
               {"all": [_cond("process.name", "equals", "mimikatz.exe")]}, "critical", "3",
               thresholds=_dedup(_HOST, 600)),

    _make_rule("00000000-0000-4000-8000-000000000011", "Suspicious Bash History Deletion", "Defense Evasion", "T1070", "Defense Evasion", "process.command_line", "contains", "rm ~/.bash_history", "high", "1"),
    # only task creation, not queries
    _make_rule("00000000-0000-4000-8000-000000000012", "Scheduled Task Creation", "Persistence", "T1053", "Persistence",
               {"all": [_cond("process.name", "equals", "schtasks.exe"), _cond("process.command_line", "contains", "/create")]},
               "low", "3"),
    # only writes to a Run key, not reads
    _make_rule("00000000-0000-4000-8000-000000000013", "Registry Run Keys", "Persistence", "T1547", "Persistence",
               {"all": [_cond("process.command_line", "contains", "CurrentVersion\\Run")],
                "any": [_cond("process.command_line", "contains", "reg add"),
                        _cond("process.command_line", "contains", "reg.exe add"),
                        _cond("process.command_line", "contains", "Set-ItemProperty"),
                        _cond("process.command_line", "contains", "New-ItemProperty")]},
               "high", "3"),
    # threat-intel match; one alert per source/destination pair per hour
    _make_rule("00000000-0000-4000-8000-000000000014", "Tor Network Connection", "Command and Control", "T1090", "C2",
               {"all": [_cond("destination.ti_enrichment.source", "equals", "tor_exit_node")]}, "high", "3",
               thresholds=_dedup(["source.ip", "destination.ip"], 3600)),
    _make_rule("00000000-0000-4000-8000-000000000015", "Log Clearing", "Defense Evasion", "T1070", "Defense Evasion", "process.command_line", "contains", "wevtutil cl", "high", "1"),
    # only remote/process-creating WMI use
    _make_rule("00000000-0000-4000-8000-000000000016", "WMI Execution", "Execution", "T1047", "Execution",
               {"all": [_cond("process.name", "equals", "wmic.exe")],
                "any": [_cond("process.command_line", "contains", "process call create"),
                        _cond("process.command_line", "contains", "/node:")]},
               "medium", "3"),
    # tar -czf is common in backups: low severity
    _make_rule("00000000-0000-4000-8000-000000000017", "Data Staging", "Collection", "T1074", "Collection",
               {"all": [_cond("process.command_line", "contains", "tar -czf")]}, "low", "3"),
    # RDP fan-out: one source to >=5 distinct hosts on 3389 within 10 min
    _make_rule("00000000-0000-4000-8000-000000000018", "RDP Abuse", "Lateral Movement", "T1021", "Lateral Movement",
               {"all": [_cond("destination.port", "equals", 3389), _cond("event_type", "in", _CONN_TYPES)]}, "medium", "3",
               thresholds={"aggregation": "distinct_count", "unique_values_for": "destination.ip", "count": 5,
                           "time_window_seconds": 600, "group_by": ["source.ip"], "suppress_seconds": 1800}),
    # one requesting host asking for TGS tickets for >=5 distinct SPNs within 5 min
    # (grouped by source.ip: user.name is not populated by the Suricata/generic normalizers)
    _make_rule("00000000-0000-4000-8000-000000000019", "Kerberoasting", "Credential Access", "T1558", "Credential Access",
               {"all": [_cond("event_type", "equals", "ticket_request")]}, "high", "3",
               thresholds={"aggregation": "distinct_count", "unique_values_for": "raw_event.service_name", "count": 5,
                           "time_window_seconds": 300, "group_by": ["source.ip"], "suppress_seconds": 1800}),
    # admin scripts use Invoke-WebRequest too: low severity
    _make_rule("00000000-0000-4000-8000-000000000020", "Suspicious Download", "Initial Access", "T1189", "Initial Access",
               {"all": [_cond("process.command_line", "contains", "Invoke-WebRequest")]}, "low", "3"),
    # procdump of LSASS only
    _make_rule("00000000-0000-4000-8000-000000000021", "LSASS Memory Dump", "Credential Access", "T1003", "Credential Access",
               {"all": [_cond("process.command_line", "contains", "procdump"), _cond("process.command_line", "contains", "lsass")]},
               "critical", "3"),

    # Native Suricata & Wazuh telemetry rules
    _make_rule(
        "00000000-0000-4000-8000-000000000022",
        "Suricata Web Application Attack",
        "Initial Access", "T1190", "Web Attack",
        {
            "all": [_cond("event_type", "equals", "http")],
            "any": [
                _cond("http.uri", "contains", "vulnerabilities"),
                _cond("http.uri", "contains", "<script"),
                _cond("http.uri", "regex_match", _W + r"union" + _NW + r"[^&]*" + _W + r"select" + _NW),
                _cond("http.uri", "regex_match", _W + r"select" + _NW + r"[^&]*" + _W + r"from" + _NW),
                _cond("http.uri", "regex_match", r"xp_cmdshell|" + _W + r"exec(ute)?(\s|\+|%20)+(master|xp_|sp_)"),
                _cond("http.uri", "contains", "' or '"),
                _cond("http.uri", "contains", "/bin/")
            ]
        },
        sev="high", version="3",
        thresholds=_dedup(["source.ip", "destination.ip"], 300)
    ),
    _make_rule(
        "00000000-0000-4000-8000-000000000023",
        "Suricata NIDS Signature Alert",
        "Initial Access", "T1190", "Network IDS",
        {
            "all": [
                _cond("event_type", "equals", "alert"),
                _cond("threat.signature", "exists")
            ]
        },
        sev="high", version="3",
        thresholds=_dedup(["source.ip", "destination.ip", "threat.signature"], 300)
    ),
    _make_rule(
        "00000000-0000-4000-8000-000000000024",
        "Suricata Network Scanner Detection",
        "Discovery", "T1046", "Reconnaissance",
        {
            "all": [_cond("event_type", "equals", "http")],
            "any": [
                _cond("http.user_agent", "contains", "nmap"),
                _cond("http.user_agent", "contains", "nikto"),
                _cond("http.user_agent", "contains", "sqlmap"),
                _cond("http.user_agent", "contains", "masscan"),
                _cond("http.user_agent", "contains", "gobuster")
            ]
        },
        sev="medium", version="3",
        thresholds=_dedup(["source.ip"], 600)
    ),
    _make_rule(
        "00000000-0000-4000-8000-000000000025",
        "Wazuh High-Level Security Alert",
        "Execution", "T1059", "Host EDR",
        {
            "all": [
                _cond("event_type", "equals", "wazuh_alert"),
                _cond("rule.level", "greater_than", 5)
            ]
        },
        sev="high", version="3",
        thresholds=_dedup(["rule.id", "source.hostname"], 300)
    ),
    _make_rule(
        "00000000-0000-4000-8000-000000000026",
        "Wazuh Rootcheck Anomaly",
        "Defense Evasion", "T1070", "Rootcheck",
        {
            "all": [_cond("event_type", "equals", "wazuh_alert")],
            "any": [
                _cond("decoder", "equals", "rootcheck"),
                _cond("decoder.name", "equals", "rootcheck"),
                _cond("rule.groups", "contains", "rootcheck"),
                _cond("rule.groups", "contains", "syscheck"),
                # threat.category (alias of rule.groups) keeps only groups[0]; check the full list too
                _cond("raw_event.rule.groups", "contains", "rootcheck"),
                _cond("raw_event.rule.groups", "contains", "syscheck")
            ]
        },
        sev="high", version="3"
    ),
    _make_rule(
        "00000000-0000-4000-8000-000000000027",
        "Suricata Network Anomaly Detection",
        "Defense Evasion", "T1001", "Anomaly",
        {
            "all": [
                _cond("event_type", "equals", "anomaly"),
                _cond("severity", "in_list", ["medium", "high", "critical", "1", "2"])
            ]
        },
        sev="medium", version="3",
        thresholds=_dedup(["source.ip", "destination.ip"], 300)
    ),
    _make_rule(
        "00000000-0000-4000-8000-000000000028",
        "Suricata Executable File Inspection",
        "Collection", "T1005", "File Info",
        {
            "all": [_cond("event_type", "equals", "fileinfo")],
            # Suricata EVE reports fileinfo.filename; file.name is kept for other producers
            "any": [_cond(field, "ends_with", ext)
                    for field in ("file.name", "fileinfo.filename")
                    for ext in (".exe", ".dll", ".sh", ".elf", ".bat", ".ps1")]
        },
        sev="medium", version="3"
    ),
    # IDS C2/trojan signature hits, split out of rule 04 (single-event, IDS alerts only)
    _make_rule(
        "00000000-0000-4000-8000-000000000029",
        "IDS C2/Trojan Signature",
        "Command and Control", "T1071", "C2",
        {
            "all": [_cond("event_type", "equals", "alert")],
            "any": [
                _cond("threat.signature", "contains", "meterpreter"),
                _cond("threat.signature", "contains", "cobalt"),
                _cond("threat.category", "contains", "trojan"),
                _cond("threat.category", "contains", "command and control")
            ]
        },
        sev="high", version="3"
    ),
    # low-and-slow password guessing below rule 01's 5-in-5-min threshold: >=20 failures per
    # source->target within 24 h
    _make_rule("00000000-0000-4000-8000-000000000030", "Low-and-Slow Brute Force Authentication", "Credential Access", "T1110",
               "Authentication", _AUTH_FAILURE, "medium", "3",
               thresholds={"aggregation": "count", "count": 20, "time_window_seconds": 86400,
                           "group_by": ["source.ip", "destination.ip"], "suppress_seconds": 86400}),
]


def _public(obj):
    """Drop runtime keys (e.g. the matcher's cached ``_indexed_set``) before serialising."""
    if isinstance(obj, dict):
        return {k: _public(v) for k, v in obj.items() if not str(k).startswith("_")}
    if isinstance(obj, list):
        return [_public(v) for v in obj]
    return obj


def render_rule(rule: dict) -> str:
    """Canonical on-disk form of a default rule (used by ensure_default_pack and export)."""
    return json.dumps(_public(rule), indent=4) + "\n"


def export_default_pack(rules_dir: str) -> List[str]:
    """Write every default rule to ``rules_dir`` unconditionally and remove stale default files.

    Used to regenerate the committed ``data/rule-repository/`` from DEFAULT_RULES,
    which is the single source of truth. Returns the written paths.
    """
    os.makedirs(rules_dir, exist_ok=True)
    wanted = {f"{r['rule_id']}.json" for r in DEFAULT_RULES}
    for name in os.listdir(rules_dir):
        if name.startswith("00000000-0000-4000-8000-") and name.endswith(".json") and name not in wanted:
            os.remove(os.path.join(rules_dir, name))
    written = []
    for rule in DEFAULT_RULES:
        path = os.path.join(rules_dir, f"{rule['rule_id']}.json")
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(render_rule(rule))
        written.append(path)
    return written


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

        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(render_rule(rule))
        count += 1

    if count > 0:
        logger.info(f"Loaded/Updated {count} version-aware default detections into {rules_dir}")


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Export the default rule pack (single source of truth).")
    parser.add_argument("--export", metavar="DIR", required=True,
                        help="directory to (re)generate, e.g. data/rule-repository")
    args = parser.parse_args()
    for p in export_default_pack(args.export):
        print(p)
