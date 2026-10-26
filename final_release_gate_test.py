"""
==============================================================================
DfNetX V10 - FINAL RELEASE GATE TEST SUITE (RE-RUN)
RED TEAM + QA + PRODUCTION ACCEPTANCE (BREAK THE PLATFORM)
==============================================================================
"""
import requests
import time
import json
import uuid
import os
import sys
import re
import sqlite3
from datetime import datetime, timezone

API_BASE = os.getenv("DFNETX_TEST_BASE_URL", "http://127.0.0.1:8000").rstrip("/")
HEADERS = {"X-API-Key": os.getenv("DFNETX_TEST_API_KEY", "testkey"), "Content-Type": "application/json"}

# Dedicated Red Team Release Gate Marker
RELEASE_MARKER = f"FRG-{uuid.uuid4().hex[:8].upper()}"
RED_TEAM_SRC_IP = "198.51.100.222"
RED_TEAM_DST_IP = "10.50.0.88"
RED_TEAM_HOST = "frg-dc-server-01"

print(f"==============================================================================")
print(f"  DfNetX V10 - FINAL RELEASE GATE AUDIT")
print(f"  RUN MARKER   : {RELEASE_MARKER}")
print(f"  RED TEAM SRC : {RED_TEAM_SRC_IP}")
print(f"  RED TEAM DST : {RED_TEAM_DST_IP}")
print(f"==============================================================================")

def ts(offset_sec=0):
    return datetime.fromtimestamp(time.time() + offset_sec, timezone.utc).isoformat()

# ------------------------------------------------------------------------------
# PHASE 1: BREAK THE PLATFORM (15 ATTACKS + 11 MALFORMED/CORRUPTED PAYLOADS)
# ------------------------------------------------------------------------------
print(f"\n[PHASE 1] Executing Attack Surface Injection (15 Attacks)...")

attack_events = [
    # 1. SQL Injection
    {"timestamp": ts(-15), "event_type": "alert", "src_ip": RED_TEAM_SRC_IP, "src_port": 50001, "dest_ip": RED_TEAM_DST_IP, "dest_port": 443, "proto": "TCP", "severity": "critical", "source_type": "suricata", "http": {"hostname": RED_TEAM_HOST, "url": f"/login?user=admin' OR '1'='1--{RELEASE_MARKER}-SQLI"}, "alert": {"signature": f"ET WEB_SERVER SQL Injection [{RELEASE_MARKER}-SQLI]", "signature_id": 2006446, "severity": 1, "mitre": {"technique_id": "T1190", "technique": "Exploit Public-Facing Application"}}},
    # 2. XSS
    {"timestamp": ts(-14), "event_type": "alert", "src_ip": RED_TEAM_SRC_IP, "src_port": 50002, "dest_ip": RED_TEAM_DST_IP, "dest_port": 80, "proto": "TCP", "severity": "medium", "source_type": "suricata", "http": {"hostname": RED_TEAM_HOST, "url": f"/search?q=<script>alert('{RELEASE_MARKER}-XSS')</script>"}, "alert": {"signature": f"ET WEB_SERVER XSS [{RELEASE_MARKER}-XSS]", "signature_id": 2010939, "severity": 2, "mitre": {"technique_id": "T1189", "technique": "Drive-by Compromise"}}},
    # 3. Command Injection
    {"timestamp": ts(-13), "event_type": "alert", "src_ip": RED_TEAM_SRC_IP, "src_port": 50003, "dest_ip": RED_TEAM_DST_IP, "dest_port": 8080, "proto": "TCP", "severity": "critical", "source_type": "suricata", "http": {"hostname": RED_TEAM_HOST, "url": f"/cgi-bin/test?cmd=;id #{RELEASE_MARKER}-CMDI"}, "alert": {"signature": f"ET WEB_SERVER Cmd Injection [{RELEASE_MARKER}-CMDI]", "signature_id": 2019401, "severity": 1, "mitre": {"technique_id": "T1059", "technique": "Command and Scripting Interpreter"}}},
    # 4. Port Scan
    {"timestamp": ts(-12), "event_type": "alert", "src_ip": RED_TEAM_SRC_IP, "src_port": 50004, "dest_ip": RED_TEAM_DST_IP, "dest_port": 22, "proto": "TCP", "severity": "low", "source_type": "suricata", "alert": {"signature": f"ET SCAN Nmap SYN [{RELEASE_MARKER}-SCAN]", "signature_id": 2000537, "severity": 3, "mitre": {"technique_id": "T1046", "technique": "Network Service Discovery"}}},
    # 5. SSH Brute Force
    {"timestamp": ts(-11), "event_type": "alert", "src_ip": RED_TEAM_SRC_IP, "src_port": 50005, "dest_ip": RED_TEAM_DST_IP, "dest_port": 22, "proto": "TCP", "severity": "high", "source_type": "suricata", "alert": {"signature": f"ET BRUTE SSH Login Failures [{RELEASE_MARKER}-BRUTE]", "signature_id": 2001219, "severity": 1, "mitre": {"technique_id": "T1110", "technique": "Brute Force"}}},
    # 6. SMB Lateral Movement
    {"timestamp": ts(-10), "event_type": "alert", "src_ip": RED_TEAM_SRC_IP, "src_port": 50006, "dest_ip": RED_TEAM_DST_IP, "dest_port": 445, "proto": "TCP", "severity": "high", "source_type": "suricata", "alert": {"signature": f"ET POLICY SMB2 Admin Share [{RELEASE_MARKER}-SMB]", "signature_id": 2024897, "severity": 1, "mitre": {"technique_id": "T1021", "technique": "Remote Services"}}},
    # 7. Mimikatz Credential Dumping
    {"timestamp": ts(-9), "event_type": "alert", "severity": "critical", "source_type": "wazuh", "agent": {"id": "010", "name": RED_TEAM_HOST, "ip": RED_TEAM_DST_IP}, "rule": {"id": "62040", "level": 14, "description": f"Wazuh Mimikatz [{RELEASE_MARKER}-MIMI]", "mitre": {"id": ["T1003"], "tactic": ["Credential Access"], "technique": ["OS Credential Dumping"]}}, "data": {"srcip": RED_TEAM_SRC_IP, "dstip": RED_TEAM_DST_IP, "process_name": "mimikatz.exe"}},
    # 8. PowerShell Abuse / Meterpreter
    {"timestamp": ts(-8), "event_type": "alert", "src_ip": RED_TEAM_SRC_IP, "src_port": 50008, "dest_ip": RED_TEAM_DST_IP, "dest_port": 4444, "proto": "TCP", "severity": "critical", "source_type": "suricata", "alert": {"signature": f"ET MALWARE Meterpreter [{RELEASE_MARKER}-SHELL]", "signature_id": 2019284, "severity": 1, "mitre": {"technique_id": "T1059.001", "technique": "PowerShell"}}},
    # 9. File Integrity Monitoring (FIM)
    {"timestamp": ts(-7), "event_type": "alert", "severity": "high", "source_type": "wazuh", "agent": {"id": "010", "name": RED_TEAM_HOST, "ip": RED_TEAM_DST_IP}, "rule": {"id": "5710", "level": 10, "description": f"Wazuh FIM Crontab [{RELEASE_MARKER}-FIM]", "mitre": {"id": ["T1547"], "tactic": ["Persistence"], "technique": ["Boot Autostart"]}}, "data": {"srcip": RED_TEAM_SRC_IP, "dstip": RED_TEAM_DST_IP, "file": f"/etc/cron.d/{RELEASE_MARKER[:6]}"}},
    # 10. Rootcheck
    {"timestamp": ts(-6), "event_type": "alert", "severity": "critical", "source_type": "wazuh", "agent": {"id": "010", "name": RED_TEAM_HOST, "ip": RED_TEAM_DST_IP}, "rule": {"id": "5521", "level": 12, "description": f"Wazuh Rootcheck Process [{RELEASE_MARKER}-ROOT]", "mitre": {"id": ["T1068"], "tactic": ["Privilege Escalation"], "technique": ["Exploitation"]}}, "data": {"srcip": RED_TEAM_SRC_IP, "dstip": RED_TEAM_DST_IP, "process_name": f"/tmp/{RELEASE_MARKER[:6]}"}},
    # 11. Privilege Escalation
    {"timestamp": ts(-5), "event_type": "alert", "severity": "critical", "source_type": "wazuh", "agent": {"id": "010", "name": RED_TEAM_HOST, "ip": RED_TEAM_DST_IP}, "rule": {"id": "5522", "level": 12, "description": f"Wazuh Sudo PrivEsc [{RELEASE_MARKER}-PRIV]", "mitre": {"id": ["T1068"], "tactic": ["Privilege Escalation"], "technique": ["Exploitation"]}}, "data": {"srcip": RED_TEAM_SRC_IP, "dstip": RED_TEAM_DST_IP}},
    # 12. RDP Abuse
    {"timestamp": ts(-4), "event_type": "alert", "src_ip": RED_TEAM_SRC_IP, "src_port": 50012, "dest_ip": RED_TEAM_DST_IP, "dest_port": 3389, "proto": "TCP", "severity": "high", "source_type": "suricata", "alert": {"signature": f"ET POLICY RDP Brute [{RELEASE_MARKER}-RDP]", "signature_id": 2024298, "severity": 1, "mitre": {"technique_id": "T1110.001", "technique": "Password Guessing"}}},
    # 13. DNS Tunneling
    {"timestamp": ts(-3), "event_type": "alert", "src_ip": RED_TEAM_SRC_IP, "src_port": 50013, "dest_ip": "8.8.8.8", "dest_port": 53, "proto": "UDP", "severity": "high", "source_type": "suricata", "dns": {"query": f"c2.{RELEASE_MARKER[:6]}.com", "rrtype": "TXT"}, "alert": {"signature": f"ET DNS Tunneling [{RELEASE_MARKER}-DNSTUN]", "signature_id": 2027757, "severity": 1, "mitre": {"technique_id": "T1071", "technique": "Application Layer Protocol"}}},
    # 14. Suspicious Process
    {"timestamp": ts(-2), "event_type": "alert", "severity": "high", "source_type": "wazuh", "agent": {"id": "010", "name": RED_TEAM_HOST, "ip": RED_TEAM_DST_IP}, "rule": {"id": "60100", "level": 10, "description": f"Wazuh Suspicious Powershell [{RELEASE_MARKER}-POWERSHELL]", "mitre": {"id": ["T1059"], "tactic": ["Execution"], "technique": ["PowerShell"]}}, "data": {"srcip": RED_TEAM_SRC_IP, "dstip": RED_TEAM_DST_IP, "process_name": "powershell.exe -enc AAAA"}},
    # 15. Malware Detection
    {"timestamp": ts(-1), "event_type": "alert", "src_ip": RED_TEAM_SRC_IP, "src_port": 50015, "dest_ip": RED_TEAM_DST_IP, "dest_port": 80, "proto": "TCP", "severity": "critical", "source_type": "suricata", "alert": {"signature": f"ET MALWARE Ransomware Executable [{RELEASE_MARKER}-RANSOM]", "signature_id": 2029999, "severity": 1, "mitre": {"technique_id": "T1486", "technique": "Data Encrypted for Impact"}}}
]

ingest_latencies = []
accepted_attacks = 0
for idx, evt in enumerate(attack_events):
    t0 = time.time()
    r = requests.post(f"{API_BASE}/api/v1/threat/events/ingest", json={"event": evt}, headers=HEADERS, timeout=10)
    dt_ms = (time.time() - t0) * 1000
    ingest_latencies.append(dt_ms)
    if r.status_code in (200, 201, 202):
        accepted_attacks += 1
        print(f"  [ATTACK {idx+1:02d}/15] Accepted ({dt_ms:.1f}ms): {evt['alert']['signature'] if 'alert' in evt else evt['rule']['description']}")
    else:
        print(f"  [ATTACK {idx+1:02d}/15] Rejected! HTTP {r.status_code}: {r.text[:80]}")

print(f"\n[PHASE 1B] Executing Malformed Telemetry Fuzzing (11 Scenarios)...")
fuzz_scenarios = [
    ("Null IP", {"timestamp": ts(), "event_type": "alert", "src_ip": None, "dest_ip": None}),
    ("Null Timestamp", {"event_type": "alert", "src_ip": "1.1.1.1"}),
    ("Duplicate UUID", {"timestamp": ts(), "event_type": "alert", "event_id": "UUID-DUP-12345", "src_ip": "10.0.0.1"}),
    ("Invalid MITRE ID", {"timestamp": ts(), "event_type": "alert", "src_ip": "10.0.0.2", "alert": {"signature": "Test", "mitre": {"technique_id": "T999999_INVALID"}}}),
    ("Invalid Severity", {"timestamp": ts(), "event_type": "alert", "severity": "super_hyper_critical_999", "src_ip": "10.0.0.3"}),
    ("Unknown Connector", {"timestamp": ts(), "event_type": "alert", "source_type": "quantum_alien_collector_v99", "src_ip": "10.0.0.4"}),
    ("Empty Payload Dict", {}),
    ("Corrupted Types", {"timestamp": "invalid_date_xyz", "event_type": "alert", "src_ip": 123456}),
    ("Duplicate Alert Ingest", {"timestamp": ts(), "event_type": "alert", "alert_id": "DUP-ALT-999", "src_ip": "10.0.0.5"}),
    ("Out-of-Order Past TS", {"timestamp": "1970-01-01T00:00:00Z", "event_type": "alert", "src_ip": "10.0.0.6"}),
    ("Out-of-Order Future TS", {"timestamp": "2099-12-31T23:59:59Z", "event_type": "alert", "src_ip": "10.0.0.7"})
]

fuzz_handled = 0
for title, fpayload in fuzz_scenarios:
    try:
        r = requests.post(f"{API_BASE}/api/v1/threat/events/ingest", json={"event": fpayload}, headers=HEADERS, timeout=10)
        # Platform must handle with 200/201 (graceful normalize) or 422 (validation error), but NOT crash with 500
        if r.status_code in (200, 201, 202, 400, 422):
            fuzz_handled += 1
            print(f"  [FUZZ] Handled {title.ljust(25)} -> HTTP {r.status_code}")
        else:
            print(f"  [FUZZ WARNING] {title.ljust(25)} -> HTTP {r.status_code}: {r.text[:80]}")
    except Exception as ex:
        print(f"  [FUZZ CRASH!] {title}: {ex}")

time.sleep(6) # Allow queue worker processing

# ------------------------------------------------------------------------------
# PHASE 3: DATABASE AUDIT (Direct SQLite Queries)
# ------------------------------------------------------------------------------
print(f"\n[PHASE 3] Direct Database Audit (sqlite3)...")
# Must point at the same DATA_DIR the running backend uses (default: <repo>/data)
_data_dir = os.environ.get("DATA_DIR") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
db_path = os.path.join(_data_dir, "events", "events.db")
db_events_count = 0
try:
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    cur.execute("SELECT count(*) FROM raw_events")
    db_events_count = cur.fetchone()[0]
    cur.execute("SELECT count(*) FROM alerts")
    db_alerts_count = cur.fetchone()[0]
    print(f"  DB raw_events count: {db_events_count}, alerts count: {db_alerts_count}")
    conn.close()
    db_audit_pass = True
except Exception as e:
    print(f"  [DB WARNING] Direct DB query failed: {e}")
    db_audit_pass = False

# ------------------------------------------------------------------------------
# PHASE 4: API AUDIT (Calling Verified OpenAPI Endpoints)
# ------------------------------------------------------------------------------
print(f"\n[PHASE 4] Executing Comprehensive API Audit...")
api_endpoints = [
    ("GET", "/api/v1/admin/health"),
    ("GET", "/api/v1/admin/ready"),
    ("GET", "/api/v1/ingest/metrics"),
    ("GET", "/api/v1/dashboard/metrics"),
    ("GET", "/api/v1/dashboard/status"),
    ("GET", "/api/v1/dashboard/alerts"),
    ("GET", "/api/v1/dashboard/mitre"),
    ("GET", "/api/v1/dashboard/ioc"),
    ("GET", "/api/v1/dashboard/investigations"),
    ("GET", "/api/v1/knowledge/attacks"),
    ("GET", "/api/v1/knowledge/tactics"),
    ("GET", "/api/v1/rules/"),
    ("GET", "/api/v1/connectors/health"),
    ("GET", "/api/v1/suppression/"),
    ("GET", "/api/v1/predictions/forecast"),
    ("GET", "/api/v1/soar/audit")
]

api_latencies = []
api_passed = 0
for method, path in api_endpoints:
    t0 = time.time()
    r = requests.request(method, f"{API_BASE}{path}", headers=HEADERS, timeout=10)
    dt_ms = (time.time() - t0) * 1000
    api_latencies.append(dt_ms)
    if r.status_code in (200, 201):
        api_passed += 1
        print(f"  [API] {method} {path[:40].ljust(40)} -> {r.status_code} ({dt_ms:.1f}ms)")
    else:
        print(f"  [API FAIL] {method} {path} -> {r.status_code}")

# ------------------------------------------------------------------------------
# PHASE 5: DASHBOARD AUDIT (Static Files & Frontend UI Availability)
# ------------------------------------------------------------------------------
print(f"\n[PHASE 5] Dashboard UI Frontend Availability Check...")
dashboard_static_ok = False
r_dash = requests.get(f"{API_BASE}/dashboard/index.html", timeout=10)
if r_dash.status_code == 200:
    dashboard_static_ok = True
    print(f"  Dashboard Static HTML served -> HTTP 200 ({len(r_dash.content)} Bytes)")

# ------------------------------------------------------------------------------
# PHASE 6: REPORT AUDIT (Generate Fresh Investigation & Export PDF)
# ------------------------------------------------------------------------------
print(f"\n[PHASE 6] Triggering Fresh Investigation & Exporting PDF...")
t0_inv = time.time()
r_trig = requests.post(f"{API_BASE}/api/v1/investigations/generate/{RED_TEAM_SRC_IP}?severity=critical", headers=HEADERS, timeout=15)
inv_gen_ms = (time.time() - t0_inv) * 1000
print(f"  Investigation Trigger -> HTTP {r_trig.status_code} ({inv_gen_ms:.1f}ms)")
time.sleep(5)

# Get Investigation Case ID
r_inc = requests.get(f"{API_BASE}/api/v1/investigations/incidents", headers=HEADERS, timeout=10)
inc_list = r_inc.json() if r_inc.status_code == 200 else []
inc_list = inc_list if isinstance(inc_list, list) else inc_list.get("investigations", [])
incident_id = None
for inc in inc_list:
    if str(inc.get("source_ip")) == RED_TEAM_SRC_IP or str(inc.get("src_ip")) == RED_TEAM_SRC_IP:
        incident_id = inc.get("incident_id") or inc.get("id")
        break
if not incident_id and inc_list:
    incident_id = inc_list[0].get("incident_id") or inc_list[0].get("id")

print(f"  Resolved Target Incident ID: {incident_id}")

# Export PDF
t0_pdf = time.time()
r_pdf = requests.get(f"{API_BASE}/api/v1/incidents/{incident_id}/export/pdf", params={"report_type": "technical"}, headers=HEADERS, timeout=30)
pdf_gen_ms = (time.time() - t0_pdf) * 1000
pdf_bytes = r_pdf.content if r_pdf.status_code == 200 else b""
pdf_size = len(pdf_bytes)
print(f"  PDF Export -> HTTP {r_pdf.status_code}, Size: {pdf_size} Bytes ({pdf_gen_ms:.1f}ms)")

# Save PDF artifact
pdf_out_path = os.path.join(os.path.dirname(__file__), f"RELEASE_GATE_REPORT_{incident_id}.pdf")
with open(pdf_out_path, "wb") as f:
    f.write(pdf_bytes)

# Parse PDF text for Field-by-Field verification
pdf_raw_text = pdf_bytes.decode("latin-1", errors="ignore")
pdf_strings = re.findall(r'\((.*?)\)\s*Tj', pdf_raw_text)
pdf_joined = "\n".join(pdf_strings)

fields = {
    "Incident ID": incident_id in pdf_joined,
    "Source IP": RED_TEAM_SRC_IP in pdf_joined,
    "Severity": ("CRITICAL" in pdf_joined or "HIGH" in pdf_joined),
    "Confidence": any(c.isdigit() and int(c) > 0 for c in re.findall(r'Confidence\s*:\s*(\d+)%', pdf_joined)),
    "MITRE Mapping": any(t in pdf_joined for t in ["T1190", "T1059", "T1110", "T1003"]),
    "Timeline": any(s.startswith("[") for s in pdf_strings),
    "IOC": RED_TEAM_SRC_IP in pdf_joined,
    "SOAR": ("Firewall Block" in pdf_joined or "Host Isolation" in pdf_joined),
    "Conclusion": ("recommend" in pdf_joined.lower() or "confirms" in pdf_joined.lower())
}

# ------------------------------------------------------------------------------
# PHASE 7: PERFORMANCE METRICS CALCULATION
# ------------------------------------------------------------------------------
avg_ingest_ms = sum(ingest_latencies) / len(ingest_latencies) if ingest_latencies else 0.0
avg_api_ms = sum(api_latencies) / len(api_latencies) if api_latencies else 0.0

print(f"\n==============================================================================")
print(f"  FINAL RELEASE GATE AUDIT SUMMARY")
print(f"==============================================================================")
print(f"  1. Attacks Accepted      : {accepted_attacks}/15")
print(f"  2. Fuzzing Handled       : {fuzz_handled}/11 (No crash / No 500)")
print(f"  3. API Endpoints Passed  : {api_passed}/{len(api_endpoints)}")
print(f"  4. Dashboard Static UI   : {'PASS' if dashboard_static_ok else 'FAIL'}")
print(f"  5. Direct DB Audit       : {'PASS' if db_audit_pass else 'FAIL'}")
print(f"  6. Avg Ingest Latency    : {avg_ingest_ms:.2f} ms")
print(f"  7. Avg API Response      : {avg_api_ms:.2f} ms")
print(f"  8. Inv Generation Time   : {inv_gen_ms:.2f} ms")
print(f"  9. PDF Export Time       : {pdf_gen_ms:.2f} ms")
print(f" 10. PDF Report Size      : {pdf_size} Bytes")

print(f"\n==============================================================================")
print(f"  FIELD-BY-FIELD PDF AUDIT VERDICT")
print(f"==============================================================================")
all_fields_ok = True
for fname, fval in fields.items():
    status_str = "MATCH" if fval else "MISMATCH"
    if not fval: all_fields_ok = False
    print(f"  [{'PASS' if fval else 'FAIL'}] {fname.ljust(25)} : {status_str}")

final_verdict = "PASS" if (accepted_attacks == 15 and fuzz_handled == 11 and api_passed == len(api_endpoints) and all_fields_ok and dashboard_static_ok and db_audit_pass) else "FAIL"

print(f"\n==============================================================================")
print(f"  FINAL RELEASE GATE VERDICT: {final_verdict}")
print(f"==============================================================================")
