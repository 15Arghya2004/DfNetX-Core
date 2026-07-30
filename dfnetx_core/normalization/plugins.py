"""
dfnetx_core/normalization/plugins.py
Normalization plugins for various event sources.
"""
from dfnetx_core.normalization.schema import (
    CanonicalEvent,
    CanonicalEntity,
    CanonicalProcess,
    CanonicalFile,
    CanonicalUser,
    CanonicalThreat,
    CanonicalHttp,
    CanonicalDns,
    CanonicalRegistry
)


def _coerce_name(value, default=None):
    if isinstance(value, dict):
        return value.get("name", default)
    if isinstance(value, str):
        return value
    return default


def normalize_wazuh(raw: dict) -> CanonicalEvent:
    data = raw.get("data", {})
    rule = raw.get("rule", {})
    
    evt = CanonicalEvent(
        event_type="wazuh_alert",
        severity=str(rule.get("level", "info")),
        raw_event=raw
    )
    if "timestamp" in raw:
        evt.timestamp = raw["timestamp"]
    
    evt.source.ip = data.get("srcip", raw.get("agent", {}).get("ip"))
    evt.source.port = data.get("srcport")
    evt.destination.ip = data.get("dstip")
    evt.destination.port = data.get("dstport")
    
    evt.user.name = data.get("srcuser", data.get("dstuser") or data.get("win", {}).get("eventdata", {}).get("user"))
    
    evt.threat.signature = rule.get("description")
    groups = rule.get("groups", [])
    if groups:
        evt.threat.category = groups[0]

    evt.source.hostname = _coerce_name(raw.get("agent"), "unknown")
    evt.destination.hostname = _coerce_name(raw.get("manager"), "unknown")

    mitre_info = rule.get("mitre") or rule.get("mitre_mapping") or rule.get("metadata", {}).get("mitre_attack")
    if mitre_info:
        tactics = []
        techniques = []
        if isinstance(mitre_info, dict):
            raw_tactics = mitre_info.get("tactic") or mitre_info.get("tactics")
            raw_techniques = mitre_info.get("technique_id") or mitre_info.get("technique") or mitre_info.get("id")
            if isinstance(raw_tactics, str):
                tactics.append(raw_tactics)
            elif isinstance(raw_tactics, list):
                tactics.extend(raw_tactics)
            if isinstance(raw_techniques, str):
                techniques.append(raw_techniques)
            elif isinstance(raw_techniques, list):
                techniques.extend(raw_techniques)
        elif isinstance(mitre_info, list):
            for item in mitre_info:
                if isinstance(item, dict):
                    if item.get("tactic"):
                        tactics.extend(item.get("tactic") if isinstance(item.get("tactic"), list) else [item.get("tactic")])
                    tech = item.get("technique_id") or item.get("technique") or item.get("id")
                    if tech:
                        techniques.append(tech)
        evt.threat.mitre_tactics = list(dict.fromkeys([t for t in tactics if t]))
        evt.threat.mitre_techniques = list(dict.fromkeys([t for t in techniques if t]))
        
    # Sysmon data nested inside Wazuh
    win = data.get("win", {})
    event_data = win.get("eventdata", {})
    sys = win.get("system", {})
    event_id = None
    try:
        if sys.get("eventID"):
            event_id = int(sys.get("eventID"))
    except:
        pass

    if event_id:
        evt.event_type = f"sysmon_event_{event_id}"
        # Process Creation
        if event_id == 1:
            evt.process.name = event_data.get("image", "").split("\\")[-1] if event_data.get("image") else None
            evt.process.path = event_data.get("image")
            evt.process.command_line = event_data.get("commandLine")
            try:
                evt.process.pid = int(event_data.get("processId"))
            except:
                pass
            evt.process.parent_pid = int(event_data.get("parentProcessId")) if event_data.get("parentProcessId") else None
            evt.process.parent_name = event_data.get("parentImage", "").split("\\")[-1] if event_data.get("parentImage") else None
            evt.process.parent_path = event_data.get("parentImage")
            evt.process.integrity_level = event_data.get("integrityLevel")
            evt.user.name = event_data.get("user")
            
        # Network Connection
        elif event_id == 3:
            evt.source.ip = event_data.get("sourceIp")
            evt.source.port = int(event_data.get("sourcePort")) if event_data.get("sourcePort") else None
            evt.destination.ip = event_data.get("destinationIp")
            evt.destination.port = int(event_data.get("destinationPort")) if event_data.get("destinationPort") else None
            evt.process.name = event_data.get("image", "").split("\\")[-1] if event_data.get("image") else None
            evt.process.path = event_data.get("image")

        # File Create
        elif event_id == 11:
            evt.file.path = event_data.get("targetFilename")
            evt.file.name = event_data.get("targetFilename", "").split("\\")[-1] if event_data.get("targetFilename") else None
            evt.file.operation = "Create"

        # Registry Event
        elif event_id in (12, 13, 14):
            evt.registry.key = event_data.get("targetObject")
            evt.registry.value_data = event_data.get("details")
            evt.registry.operation = event_data.get("eventType")

    return evt

def normalize_sysmon(raw: dict) -> CanonicalEvent:
    event_data = raw.get("EventData", {})
    sys = raw.get("System", {})
    
    event_id = None
    try:
        event_id = int(sys.get("EventID"))
    except:
        pass

    evt_type = f"sysmon_event_{event_id}" if event_id else "sysmon_event"
    
    evt = CanonicalEvent(
        event_type=evt_type,
        severity="medium",
        raw_event=raw
    )
    
    if "TimeCreated" in sys and "SystemTime" in sys["TimeCreated"]:
        evt.timestamp = sys["TimeCreated"]["SystemTime"]
        
    # Process Creation
    if event_id == 1:
        evt.process.name = event_data.get("Image", "").split("\\")[-1] if event_data.get("Image") else None
        evt.process.path = event_data.get("Image")
        evt.process.command_line = event_data.get("CommandLine")
        try:
            evt.process.pid = int(event_data.get("ProcessId"))
        except:
            pass
        evt.process.parent_pid = int(event_data.get("ParentProcessId")) if event_data.get("ParentProcessId") else None
        evt.process.parent_name = event_data.get("ParentImage", "").split("\\")[-1] if event_data.get("ParentImage") else None
        evt.process.parent_path = event_data.get("ParentImage")
        evt.process.integrity_level = event_data.get("IntegrityLevel")
        evt.user.name = event_data.get("User")
        
    # Network Connection
    elif event_id == 3:
        evt.source.ip = event_data.get("SourceIp")
        evt.source.port = int(event_data.get("SourcePort")) if event_data.get("SourcePort") else None
        evt.destination.ip = event_data.get("DestinationIp")
        evt.destination.port = int(event_data.get("DestinationPort")) if event_data.get("DestinationPort") else None
        evt.process.name = event_data.get("Image", "").split("\\")[-1] if event_data.get("Image") else None
        evt.process.path = event_data.get("Image")

    # File Create
    elif event_id == 11:
        evt.file.path = event_data.get("TargetFilename")
        evt.file.name = event_data.get("TargetFilename", "").split("\\")[-1] if event_data.get("TargetFilename") else None
        evt.file.operation = "Create"

    # Registry Event
    elif event_id in (12, 13, 14):
        evt.registry.key = event_data.get("TargetObject")
        evt.registry.value_data = event_data.get("Details")
        evt.registry.operation = event_data.get("EventType")
        
    return evt

def normalize_suricata(raw: dict) -> CanonicalEvent:
    inner_raw = raw.get("raw", {}) if isinstance(raw.get("raw"), dict) else raw
    
    evt = CanonicalEvent(
        event_type=raw.get("event_type") or inner_raw.get("event_type", "suricata_alert"),
        severity=str(raw.get("severity") or inner_raw.get("alert", {}).get("severity", "info")),
        raw_event=raw
    )
    if "timestamp" in raw or "timestamp" in inner_raw:
        evt.timestamp = raw.get("timestamp") or inner_raw.get("timestamp")
        
    evt.source.ip = (
        raw.get("src_ip")
        or raw.get("source_ip")
        or (raw.get("source", {}).get("ip") if isinstance(raw.get("source"), dict) else None)
        or inner_raw.get("src_ip")
    )
    evt.source.port = (
        raw.get("src_port")
        or raw.get("source_port")
        or (raw.get("source", {}).get("port") if isinstance(raw.get("source"), dict) else None)
        or inner_raw.get("src_port")
    )
    evt.source.hostname = (
        (raw.get("source", {}).get("hostname") if isinstance(raw.get("source"), dict) else None)
        or (inner_raw.get("source", {}).get("hostname") if isinstance(inner_raw.get("source"), dict) else None)
        or raw.get("src_hostname")
        or (raw.get("source").get("name") if isinstance(raw.get("source"), dict) else None)
    )
    evt.destination.ip = (
        raw.get("dest_ip")
        or raw.get("destination_ip")
        or (raw.get("destination", {}).get("ip") if isinstance(raw.get("destination"), dict) else None)
        or inner_raw.get("dest_ip")
    )
    evt.destination.port = (
        raw.get("dest_port")
        or raw.get("destination_port")
        or (raw.get("destination", {}).get("port") if isinstance(raw.get("destination"), dict) else None)
        or inner_raw.get("dest_port")
    )
    evt.destination.hostname = (
        (raw.get("destination", {}).get("hostname") if isinstance(raw.get("destination"), dict) else None)
        or (inner_raw.get("destination", {}).get("hostname") if isinstance(inner_raw.get("destination"), dict) else None)
        or raw.get("dest_hostname")
        or raw.get("destination", {}).get("name")
    )
    
    alert = raw.get("alert") or inner_raw.get("alert", {})
    if alert and isinstance(alert, dict):
        evt.threat.signature = alert.get("signature") or raw.get("signature")
        evt.threat.category = alert.get("category") or raw.get("category")
        
    # Process HTTP details if present
    h = raw.get("http") or inner_raw.get("http")
    if isinstance(h, dict):
        evt.http.method = h.get("http_method")
        evt.http.uri = h.get("url")
        evt.http.user_agent = h.get("http_user_agent")
        evt.http.status_code = int(h.get("status")) if h.get("status") else None
        evt.http.length = int(h.get("length")) if h.get("length") else None

    # Process DNS details if present
    d = raw.get("dns") or inner_raw.get("dns")
    if isinstance(d, dict):
        evt.dns.query = d.get("rrname")
        evt.dns.query_type = d.get("rrtype")
        evt.dns.response_code = d.get("rcode")
        answers = d.get("answers", [])
        if answers:
            evt.dns.resolved_ips = [a.get("rdata") for a in answers if isinstance(a, dict) and a.get("rdata")]

    return evt

def normalize_zeek(raw: dict) -> CanonicalEvent:
    log_type = raw.get("_path", raw.get("log_type", "conn"))
    evt = CanonicalEvent(
        event_type=f"zeek_{log_type}",
        severity="info",
        raw_event=raw,
    )
    if "ts" in raw:
        try:
            from datetime import datetime, timezone
            evt.timestamp = datetime.fromtimestamp(float(raw["ts"]), tz=timezone.utc).isoformat()
        except Exception:
            pass

    evt.source.ip = raw.get("id.orig_h") or raw.get("orig_h")
    try:
        evt.source.port = int(raw.get("id.orig_p") or raw.get("orig_p", 0)) or None
    except Exception:
        pass

    evt.destination.ip = raw.get("id.resp_h") or raw.get("resp_h")
    try:
        evt.destination.port = int(raw.get("id.resp_p") or raw.get("resp_p", 0)) or None
    except Exception:
        pass

    proto = raw.get("proto", "")
    evt.network["protocol"] = proto

    bytes_out = raw.get("orig_bytes")
    if bytes_out is not None:
        evt.network["bytes_out"] = bytes_out

    # Zeek DNS log
    if log_type == "dns":
        evt.dns.query = raw.get("query")
        evt.dns.query_type = raw.get("qtype_name")
        evt.dns.response_code = raw.get("rcode_name")
        answers = raw.get("answers", [])
        if answers:
            evt.dns.resolved_ips = [a for a in answers if isinstance(a, str)]

    # Zeek HTTP log
    elif log_type == "http":
        evt.http.method = raw.get("method")
        evt.http.uri = raw.get("uri")
        evt.http.user_agent = raw.get("user_agent")
        evt.http.status_code = int(raw.get("status_code")) if raw.get("status_code") else None

    # Zeek files log
    elif log_type in ("files", "pe"):
        md5  = raw.get("md5")
        sha1 = raw.get("sha1")
        if md5:
            evt.file.hash_md5 = md5
        if sha1:
            evt.file.hash_sha256 = sha1

    return evt

def normalize_siem_generic(raw: dict) -> CanonicalEvent:
    evt = CanonicalEvent(
        event_type=raw.get("event_type", raw.get("eventType", raw.get("type", "siem_event"))),
        severity=str(raw.get("severity", raw.get("level", raw.get("syslog_severity", "info")))),
        raw_event=raw,
    )
    for ts_key in ("timestamp", "time", "@timestamp", "eventTime", "startTime"):
        if ts_key in raw:
            evt.timestamp = str(raw[ts_key])
            break

    for src_key in ("source_ip", "src_ip", "sourceAddress", "src", "cs1"):
        if raw.get(src_key):
            evt.source.ip = raw[src_key]; break

    for dst_key in ("destination_ip", "dst_ip", "destinationAddress", "dst", "cs2"):
        if raw.get(dst_key):
            evt.destination.ip = raw[dst_key]; break

    for sp_key in ("source_port", "src_port", "sourcePort", "spt"):
        if raw.get(sp_key):
            try: evt.source.port = int(raw[sp_key])
            except Exception: pass
            break

    for dp_key in ("destination_port", "dst_port", "destinationPort", "dpt"):
        if raw.get(dp_key):
            try: evt.destination.port = int(raw[dp_key])
            except Exception: pass
            break

    for usr_key in ("username", "user", "suser", "duser", "account"):
        if raw.get(usr_key):
            evt.user.name = raw[usr_key]; break

    for proc_key in ("process", "process_name", "app", "applicationProtocol"):
        if raw.get(proc_key):
            evt.process.name = raw[proc_key]; break

    for cmd_key in ("command_line", "commandLine", "cmd"):
        if raw.get(cmd_key):
            evt.process.command_line = raw[cmd_key]; break

    return evt

def normalize_generic(raw: dict) -> CanonicalEvent:
    evt = CanonicalEvent(
        event_type=raw.get("event_type", raw.get("type", "generic_alert")),
        severity=str(raw.get("severity", raw.get("level", "info"))),
        raw_event=raw
    )
    evt.timestamp = raw.get("timestamp", raw.get("time", evt.timestamp))

    evt.source.ip = raw.get("source_ip", raw.get("src_ip"))
    evt.destination.ip = raw.get("destination_ip", raw.get("dst_ip"))
    evt.user.name = raw.get("username", raw.get("user"))

    return evt
