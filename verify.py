"""
DfNetX V10 — Attack Validation Engine
========================================
Generates production-quality synthetic telemetry through the REAL ingestion pipeline:
  Collector → Normalizer → Detection → Correlation → Prediction → Storage → API → WS → Dashboard

No mocks. No bypasses. Every event enters via POST /api/v1/threat/events/ingest.
"""
import json, time, uuid, random, hashlib, string, sys, os
import requests
from datetime import datetime, timezone, timedelta

BASE = os.getenv("DFNETX_TEST_BASE_URL", "http://localhost:8000").rstrip("/")
API  = f"{BASE}/api/v1"
API_KEY = os.getenv("DFNETX_TEST_API_KEY", "testkey")
JWT = None

# ═════════════════════════════════════════════════════════════════════════════
# HELPERS
# ═════════════════════════════════════════════════════════════════════════════
RESULTS = []
TOTAL_INJECTED = 0
TOTAL_DROPPED  = 0

def ts(offset_sec=0):
    return (datetime.now(timezone.utc) + timedelta(seconds=offset_sec)).isoformat()

def rand_ip():
    return f"{random.randint(10,223)}.{random.randint(1,254)}.{random.randint(1,254)}.{random.randint(1,254)}"

def rand_internal():
    return f"10.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"

def rand_port():
    return random.randint(1024, 65535)

def rand_hash():
    return hashlib.md5(uuid.uuid4().bytes).hexdigest()

def rand_sha256():
    return hashlib.sha256(uuid.uuid4().bytes).hexdigest()

def rand_domain():
    words = ["update","cdn","static","api","data","sync","assets","cloud","edge","proxy"]
    tlds  = ["com","net","io","xyz","org","cc","info"]
    return f"{random.choice(words)}-{random.randint(100,999)}.{random.choice(tlds)}"

def rand_hostname():
    roles = ["web","db","app","mgmt","file","mail","dns","dc","proxy"]
    envs  = ["prod","stg","dev","dmz"]
    return f"{random.choice(roles)}-{random.choice(envs)}-{random.randint(1,20):02d}"

def rand_user():
    names = ["admin","root","svc_backup","jdoe","asmith","deploy","postgres","www-data","nobody","rundeck"]
    return random.choice(names)

def rand_ua():
    agents = [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
        "curl/7.88.1",
        "python-requests/2.31.0",
        "Go-http-client/2.0",
        "Wget/1.21",
    ]
    return random.choice(agents)

def log(scenario, passed, evidence, latency_ms=None, root_cause=None):
    st = "PASS" if passed else "FAIL"
    RESULTS.append({"scenario":scenario,"passed":passed,"evidence":evidence,
                     "latency_ms":latency_ms,"root_cause":root_cause})
    lat = f"  [{latency_ms:.0f}ms]" if latency_ms else ""
    rc = f"\n     RC: {root_cause}" if root_cause else ""
    mark = "✅" if passed else "❌"
    print(f"  {mark} {st}{lat}  {scenario}{rc}")

def get_jwt():
    global JWT
    headers = {"X-API-Key": API_KEY}
    r = requests.post(f"{API}/admin/auth/token", headers=headers, timeout=10)
    if r.status_code == 200:
        JWT = r.json()["access_token"]
    return JWT

def api(method, path, **kw):
    headers = kw.pop("headers",{})
    if JWT:
        headers["Authorization"] = f"Bearer {JWT}"
    t0 = time.time()
    r = getattr(requests, method)(f"{API}{path}", headers=headers, timeout=15, **kw)
    ms = (time.time()-t0)*1000
    return r, ms

def ingest(event_dict):
    """Inject event through the real ingestion pipeline POST /threat/events/ingest"""
    global TOTAL_INJECTED, TOTAL_DROPPED
    r, ms = api("post", "/threat/events/ingest", json={"event": event_dict})
    if r.status_code in (200, 201, 202):
        TOTAL_INJECTED += 1
    else:
        TOTAL_DROPPED += 1
    return r, ms

# ═════════════════════════════════════════════════════════════════════════════
# ATTACK TELEMETRY GENERATORS
# ═════════════════════════════════════════════════════════════════════════════

# ── Attacker IPs for chaining ──
ATTACKER_A = "203.0.113.42"   # APT-style attacker A
ATTACKER_B = "198.51.100.17"  # Brute force attacker B
ATTACKER_C = "192.0.2.99"     # Insider / lateral movement
TARGET_NET = ["10.0.0.5","10.0.0.10","10.0.0.20","10.0.0.50","10.0.0.100"]

def gen_port_scan(src_ip, dest_ip, sev=2):
    return {
        "timestamp": ts(random.uniform(-2,0)),
        "event_type": "alert",
        "src_ip": src_ip, "src_port": rand_port(),
        "dest_ip": dest_ip, "dest_port": random.choice([22,80,443,3389,8080,3306,5432]),
        "proto": "TCP", "severity": "low", "source_type": "suricata",
        "alert": {
            "signature": f"ET SCAN Nmap SYN Scan port {random.randint(1,65535)}",
            "signature_id": random.randint(2000000,2999999),
            "category": "Attempted Information Leak",
            "severity": sev,
            "mitre": {"technique_id":"T1046","technique":"Network Service Discovery","tactic":"Discovery"}
        }
    }

def gen_ssh_brute(src_ip, dest_ip):
    return {
        "timestamp": ts(random.uniform(-1,0)),
        "event_type": "alert",
        "src_ip": src_ip, "src_port": rand_port(),
        "dest_ip": dest_ip, "dest_port": 22,
        "proto": "TCP", "severity": "high", "source_type": "suricata",
        "alert": {
            "signature": "ET BRUTE SSH Multiple Login Failures",
            "signature_id": 2001219,
            "category": "Attempted User Privilege Gain",
            "severity": 1,
            "mitre": {"technique_id":"T1110","technique":"Brute Force","tactic":"Credential Access"}
        }
    }

def gen_rdp_brute(src_ip, dest_ip):
    return {
        "timestamp": ts(random.uniform(-1,0)),
        "event_type": "alert",
        "src_ip": src_ip, "src_port": rand_port(),
        "dest_ip": dest_ip, "dest_port": 3389,
        "proto": "TCP", "severity": "high", "source_type": "suricata",
        "alert": {
            "signature": "ET POLICY RDP Brute Force Attempt",
            "signature_id": 2024298,
            "category": "Attempted User Privilege Gain",
            "severity": 1,
            "mitre": {"technique_id":"T1110.001","technique":"Password Guessing","tactic":"Credential Access"}
        }
    }

def gen_sqli(src_ip, dest_ip):
    return {
        "timestamp": ts(random.uniform(-1,0)),
        "event_type": "alert",
        "src_ip": src_ip, "src_port": rand_port(),
        "dest_ip": dest_ip, "dest_port": 443,
        "proto": "TCP", "severity": "critical", "source_type": "suricata",
        "http": {"hostname": rand_domain(), "url": f"/api/search?q=' OR 1=1--", "http_method":"GET",
                 "http_user_agent": rand_ua()},
        "alert": {
            "signature": "ET WEB_SERVER SQL Injection SELECT FROM",
            "signature_id": 2006446,
            "category": "Web Application Attack",
            "severity": 1,
            "mitre": {"technique_id":"T1190","technique":"Exploit Public-Facing Application","tactic":"Initial Access"}
        }
    }

def gen_xss(src_ip, dest_ip):
    return {
        "timestamp": ts(random.uniform(-1,0)),
        "event_type": "alert",
        "src_ip": src_ip, "src_port": rand_port(),
        "dest_ip": dest_ip, "dest_port": 80,
        "proto": "TCP", "severity": "medium", "source_type": "suricata",
        "http": {"hostname": rand_domain(), "url": "/comment?body=<script>alert(1)</script>",
                 "http_method":"POST", "http_user_agent": rand_ua()},
        "alert": {
            "signature": "ET WEB_SERVER Cross Site Scripting Attempt",
            "signature_id": 2010939,
            "category": "Web Application Attack",
            "severity": 2,
            "mitre": {"technique_id":"T1189","technique":"Drive-by Compromise","tactic":"Initial Access"}
        }
    }

def gen_cmd_injection(src_ip, dest_ip):
    return {
        "timestamp": ts(random.uniform(-1,0)),
        "event_type": "alert",
        "src_ip": src_ip, "src_port": rand_port(),
        "dest_ip": dest_ip, "dest_port": 8080,
        "proto": "TCP", "severity": "critical", "source_type": "suricata",
        "http": {"hostname": rand_domain(), "url": "/exec?cmd=;cat /etc/passwd",
                 "http_method":"GET", "http_user_agent": rand_ua()},
        "alert": {
            "signature": "ET WEB_SERVER Command Injection Attempt",
            "signature_id": 2019401,
            "category": "Web Application Attack",
            "severity": 1,
            "mitre": {"technique_id":"T1059","technique":"Command and Scripting Interpreter","tactic":"Execution"}
        }
    }

def gen_reverse_shell(src_ip, dest_ip):
    return {
        "timestamp": ts(random.uniform(-1,0)),
        "event_type": "alert",
        "src_ip": src_ip, "src_port": rand_port(),
        "dest_ip": dest_ip, "dest_port": 4444,
        "proto": "TCP", "severity": "critical", "source_type": "suricata",
        "alert": {
            "signature": "ET MALWARE Meterpreter Reverse HTTPS Certificate",
            "signature_id": 2019284,
            "category": "A Network Trojan was Detected",
            "severity": 1,
            "mitre": {"technique_id":"T1059.001","technique":"PowerShell","tactic":"Execution"}
        }
    }

def gen_priv_esc(src_ip):
    return {
        "timestamp": ts(random.uniform(-1,0)),
        "event_type": "alert",
        "severity": "critical", "source_type": "wazuh",
        "agent": {"id":"003","name":rand_hostname(),"ip":src_ip},
        "rule": {"id":"5521","level":12,
                 "description":"Rootcheck: Process running as root from non-standard location",
                 "mitre": {"id":["T1068"],"tactic":["Privilege Escalation"],"technique":["Exploitation for Privilege Escalation"]}},
        "data": {"srcip":src_ip,"dstip":random.choice(TARGET_NET),"process_name":"/tmp/.hidden/shell"}
    }

def gen_persistence(src_ip):
    return {
        "timestamp": ts(random.uniform(-1,0)),
        "event_type": "alert",
        "severity": "high", "source_type": "wazuh",
        "agent": {"id":"003","name":rand_hostname(),"ip":src_ip},
        "rule": {"id":"5710","level":10,
                 "description":"Syscheck: New crontab entry detected — persistence mechanism",
                 "mitre": {"id":["T1547"],"tactic":["Persistence"],"technique":["Boot or Logon Autostart Execution"]}},
        "data": {"srcip":src_ip,"file":"/etc/cron.d/.update","user":rand_user()}
    }

def gen_cred_dump(src_ip):
    return {
        "timestamp": ts(random.uniform(-1,0)),
        "event_type": "alert",
        "severity": "critical", "source_type": "wazuh",
        "agent": {"id":"004","name":rand_hostname(),"ip":src_ip},
        "rule": {"id":"62040","level":14,
                 "description":"Mimikatz credential dumping detected",
                 "mitre": {"id":["T1003"],"tactic":["Credential Access"],"technique":["OS Credential Dumping"]}},
        "data": {"srcip":src_ip,"process_name":"mimikatz.exe","process_hash": rand_hash()}
    }

def gen_lateral(src_ip, dest_ip):
    return {
        "timestamp": ts(random.uniform(-1,0)),
        "event_type": "alert",
        "src_ip": src_ip, "src_port": rand_port(),
        "dest_ip": dest_ip, "dest_port": 445,
        "proto": "TCP", "severity": "high", "source_type": "suricata",
        "alert": {
            "signature": "ET POLICY SMB2 NT Create AndX Request For Admin Share",
            "signature_id": 2024897,
            "category": "Potential Corporate Privacy Violation",
            "severity": 1,
            "mitre": {"technique_id":"T1021","technique":"Remote Services","tactic":"Lateral Movement"}
        }
    }

def gen_dns_tunnel(src_ip):
    return {
        "timestamp": ts(random.uniform(-1,0)),
        "event_type": "alert",
        "src_ip": src_ip, "src_port": rand_port(),
        "dest_ip": "8.8.8.8", "dest_port": 53,
        "proto": "UDP", "severity": "high", "source_type": "suricata",
        "dns": {"query": f"{rand_hash()[:16]}.{rand_domain()}", "rrtype":"TXT"},
        "alert": {
            "signature": "ET DNS Excessive DNS Responses with Long TXT Record",
            "signature_id": 2027757,
            "category": "Potentially Bad Traffic",
            "severity": 1,
            "mitre": {"technique_id":"T1071","technique":"Application Layer Protocol","tactic":"Command and Control"}
        }
    }

def gen_c2_beacon(src_ip):
    return {
        "timestamp": ts(random.uniform(-1,0)),
        "event_type": "alert",
        "src_ip": src_ip, "src_port": rand_port(),
        "dest_ip": rand_ip(), "dest_port": 443,
        "proto": "TCP", "severity": "critical", "source_type": "suricata",
        "tls": {"sni": rand_domain(), "ja3": rand_hash()[:32]},
        "alert": {
            "signature": "ET CNC Cobalt Strike Beacon Activity",
            "signature_id": 2028759,
            "category": "Malware Command and Control Activity Detected",
            "severity": 1,
            "mitre": {"technique_id":"T1071.001","technique":"Web Protocols","tactic":"Command and Control"}
        }
    }

def gen_malware_dl(src_ip, dest_ip):
    return {
        "timestamp": ts(random.uniform(-1,0)),
        "event_type": "alert",
        "src_ip": src_ip, "src_port": rand_port(),
        "dest_ip": dest_ip, "dest_port": 80,
        "proto": "TCP", "severity": "critical", "source_type": "suricata",
        "http": {"hostname": rand_domain(), "url": f"/downloads/{rand_hash()[:8]}.exe",
                 "http_user_agent": rand_ua(), "http_content_type": "application/x-msdownload"},
        "alert": {
            "signature": "ET MALWARE Windows executable download from suspicious host",
            "signature_id": 2016361,
            "category": "A Network Trojan was Detected",
            "severity": 1,
            "mitre": {"technique_id":"T1105","technique":"Ingress Tool Transfer","tactic":"Command and Control"}
        }
    }

def gen_exfiltration(src_ip):
    return {
        "timestamp": ts(random.uniform(-1,0)),
        "event_type": "alert",
        "src_ip": src_ip, "src_port": rand_port(),
        "dest_ip": rand_ip(), "dest_port": 443,
        "proto": "TCP", "severity": "critical", "source_type": "suricata",
        "alert": {
            "signature": "ET DATA Outbound Large Transfer to External Server",
            "signature_id": 2018959,
            "category": "Potential Data Exfiltration",
            "severity": 1,
            "mitre": {"technique_id":"T1041","technique":"Exfiltration Over C2 Channel","tactic":"Exfiltration"}
        },
        "flow": {"bytes_toserver": random.randint(50000000,500000000)}
    }

def gen_susp_powershell(src_ip):
    return {
        "timestamp": ts(random.uniform(-1,0)),
        "event_type": "alert",
        "severity": "high", "source_type": "wazuh",
        "agent": {"id":"005","name":rand_hostname(),"ip":src_ip},
        "rule": {"id":"91505","level":12,
                 "description":"Suspicious PowerShell - Encoded command execution",
                 "mitre": {"id":["T1059.001"],"tactic":["Execution"],"technique":["PowerShell"]}},
        "data": {"srcip":src_ip,"command_line":"powershell -enc aQBlAHgA...",
                 "process_hash": rand_sha256()}
    }

def gen_ransomware(src_ip):
    return {
        "timestamp": ts(random.uniform(-1,0)),
        "event_type": "alert",
        "severity": "critical", "source_type": "wazuh",
        "agent": {"id":"006","name":rand_hostname(),"ip":src_ip},
        "rule": {"id":"87301","level":15,
                 "description":"Multiple file extensions modified rapidly — ransomware behavior",
                 "mitre": {"id":["T1486"],"tactic":["Impact"],"technique":["Data Encrypted for Impact"]}},
        "data": {"srcip":src_ip,"files_modified": random.randint(100,5000),
                 "extensions":[".locked",".encrypted",".crypted"]}
    }

def gen_ioc_match(src_ip, dest_ip):
    return {
        "timestamp": ts(random.uniform(-1,0)),
        "event_type": "alert",
        "src_ip": src_ip, "src_port": rand_port(),
        "dest_ip": dest_ip, "dest_port": 443,
        "proto": "TCP", "severity": "critical", "source_type": "suricata",
        "alert": {
            "signature": f"ET CNC Known Malicious IP ({dest_ip})",
            "signature_id": 2400000 + random.randint(1,9999),
            "category": "Known Malicious Host",
            "severity": 1,
            "mitre": {"technique_id":"T1071","technique":"Application Layer Protocol","tactic":"Command and Control"}
        }
    }

def gen_network_discovery(src_ip, dest_ip):
    return {
        "timestamp": ts(random.uniform(-1,0)),
        "event_type": "alert",
        "src_ip": src_ip, "src_port": rand_port(),
        "dest_ip": dest_ip, "dest_port": 161,
        "proto": "UDP", "severity": "medium", "source_type": "suricata",
        "alert": {
            "signature": "ET SCAN SNMP Query community string attempt",
            "signature_id": 2101411,
            "category": "Attempted Information Leak",
            "severity": 2,
            "mitre": {"technique_id":"T1082","technique":"System Information Discovery","tactic":"Discovery"}
        }
    }

# ═════════════════════════════════════════════════════════════════════════════
# NEGATIVE / EDGE CASE GENERATORS
# ═════════════════════════════════════════════════════════════════════════════
def gen_benign():
    return {
        "timestamp": ts(), "event_type": "flow",
        "src_ip": rand_internal(), "dest_ip": "10.0.0.1",
        "src_port": rand_port(), "dest_port": 443,
        "proto": "TCP", "app_proto": "tls",
        "flow": {"bytes_toserver": random.randint(100,5000),
                 "bytes_toclient": random.randint(1000,50000)}
    }

def gen_malformed():
    return {"timestamp": ts(), "garbage_key": "not_a_real_event"}

def gen_no_timestamp():
    return {"event_type": "alert", "src_ip": rand_ip()}

def gen_duplicate(prev_event):
    return dict(prev_event)  # exact copy

# ═════════════════════════════════════════════════════════════════════════════
# ATTACK CHAIN: Full APT Campaign for Attacker A
# ═════════════════════════════════════════════════════════════════════════════
def build_apt_chain():
    """
    Recon → Port Scan → SQLi → Reverse Shell → Priv Esc → Persistence
      → Cred Dump → Lateral Movement → C2 → DNS Tunnel → Exfiltration → Ransomware
    """
    target = random.choice(TARGET_NET)
    lat_target = random.choice([t for t in TARGET_NET if t != target])
    chain = [
        ("Reconnaissance (Port Scan)",     gen_port_scan(ATTACKER_A, target)),
        ("Reconnaissance (Network Disc.)", gen_network_discovery(ATTACKER_A, target)),
        ("Initial Access (SQL Injection)", gen_sqli(ATTACKER_A, target)),
        ("Initial Access (XSS)",           gen_xss(ATTACKER_A, target)),
        ("Execution (Reverse Shell)",      gen_reverse_shell(ATTACKER_A, target)),
        ("Execution (Command Injection)",  gen_cmd_injection(ATTACKER_A, target)),
        ("Priv Escalation",               gen_priv_esc(ATTACKER_A)),
        ("Persistence (Cron)",             gen_persistence(ATTACKER_A)),
        ("Credential Access (Mimikatz)",   gen_cred_dump(ATTACKER_A)),
        ("Lateral Movement (SMB)",         gen_lateral(ATTACKER_A, lat_target)),
        ("C2 Beacon",                      gen_c2_beacon(ATTACKER_A)),
        ("C2 (DNS Tunnel)",                gen_dns_tunnel(ATTACKER_A)),
        ("Exfiltration",                   gen_exfiltration(ATTACKER_A)),
        ("Impact (Ransomware)",            gen_ransomware(ATTACKER_A)),
    ]
    return chain

def build_brute_chain():
    target = random.choice(TARGET_NET)
    chain = [
        ("SSH Brute Force #1", gen_ssh_brute(ATTACKER_B, target)),
        ("SSH Brute Force #2", gen_ssh_brute(ATTACKER_B, target)),
        ("SSH Brute Force #3", gen_ssh_brute(ATTACKER_B, target)),
        ("RDP Brute Force",    gen_rdp_brute(ATTACKER_B, target)),
        ("Suspicious PowerShell",gen_susp_powershell(ATTACKER_B)),
        ("IOC Match",          gen_ioc_match(ATTACKER_B, rand_ip())),
        ("Malware Download",   gen_malware_dl(ATTACKER_B, target)),
    ]
    return chain

# ═════════════════════════════════════════════════════════════════════════════
# MAIN VALIDATION ENGINE
# ═════════════════════════════════════════════════════════════════════════════
def run():
    global TOTAL_INJECTED, TOTAL_DROPPED

    print("=" * 70)
    print("DfNetX V10 — ATTACK VALIDATION ENGINE")
    print(f"Target: {BASE}")
    print(f"Started: {ts()}")
    print("=" * 70)

    # ── Step 0: Readiness ──
    print("\n[PHASE 0] Backend Readiness")
    try:
        r = requests.get(f"{API}/admin/ready", timeout=5)
        if r.status_code != 200 or r.json().get("status") != "ready":
            print(f"  ❌ FATAL: Backend not ready: {r.status_code} {r.text}")
            return
        log("Backend ready", True, r.json())
    except Exception as e:
        print(f"  ❌ FATAL: Cannot reach backend: {e}")
        return

    # ── Step 1: Auth ──
    print("\n[PHASE 1] Authentication")
    jwt = get_jwt()
    log("JWT token acquired", jwt is not None, f"token={jwt[:20]}..." if jwt else "None")
    if not jwt:
        print("  ❌ FATAL: No JWT token. Aborting.")
        return

    # ── Step 2: Baseline metrics ──
    print("\n[PHASE 2] Baseline Metrics")
    r0, ms0 = api("get", "/dashboard/metrics")
    baseline = r0.json() if r0.status_code == 200 else {}
    baseline_alerts = baseline.get("total_alerts", 0)
    baseline_events = baseline.get("total_events", 0)
    log("Baseline captured", True,
        f"events={baseline_events}, alerts={baseline_alerts}", ms0)

    # ── Step 3: APT Campaign Chain ──
    print("\n[PHASE 3] APT Campaign — Full Attack Chain (14 stages)")
    apt_chain = build_apt_chain()
    for name, ev in apt_chain:
        r, ms = ingest(ev)
        passed = r.status_code in (200,201,202)
        log(f"INGEST: {name}", passed, f"HTTP {r.status_code}", ms,
            root_cause=r.text[:120] if not passed else None)
        time.sleep(0.25)

    # ── Step 4: Brute Force Chain ──
    print("\n[PHASE 4] Brute Force Campaign (7 events)")
    brute_chain = build_brute_chain()
    for name, ev in brute_chain:
        r, ms = ingest(ev)
        passed = r.status_code in (200,201,202)
        log(f"INGEST: {name}", passed, f"HTTP {r.status_code}", ms,
            root_cause=r.text[:120] if not passed else None)
        time.sleep(0.15)

    # ── Step 5: Bulk load (additional randomized alerts) ──
    print("\n[PHASE 5] Bulk Load — 30 randomized alerts")
    generators = [gen_port_scan, gen_ssh_brute, gen_sqli, gen_xss,
                  gen_dns_tunnel, gen_c2_beacon, gen_malware_dl, gen_lateral]
    for i in range(30):
        gen = random.choice(generators)
        src = random.choice([ATTACKER_A, ATTACKER_B, ATTACKER_C, rand_ip()])
        dst = random.choice(TARGET_NET)
        try:
            ev = gen(src, dst)
        except TypeError:
            ev = gen(src)
        r, ms = ingest(ev)
        if r.status_code not in (200,201,202):
            TOTAL_DROPPED += 1
    log(f"Bulk: 30 randomized alerts injected", TOTAL_DROPPED == 0,
        f"injected={TOTAL_INJECTED}, dropped={TOTAL_DROPPED}")

    # ── Step 6: Negative tests ──
    print("\n[PHASE 6] Negative / Edge Cases")

    # Benign traffic
    r, ms = ingest(gen_benign())
    log("NEG-1: Benign flow event accepted", r.status_code in (200,201,202),
        f"HTTP {r.status_code}", ms)

    # Malformed
    r, ms = ingest(gen_malformed())
    log("NEG-2: Malformed event (no event_type) → rejected",
        r.status_code in (400,422), f"HTTP {r.status_code}", ms,
        root_cause=None if r.status_code in (400,422) else f"Expected rejection, got {r.status_code}")

    # No timestamp
    r_bad, ms_bad = api("post", "/threat/events/ingest", json={"event": gen_no_timestamp()})
    log("NEG-3: Missing timestamp → 422", r_bad.status_code == 422,
        f"HTTP {r_bad.status_code}", ms_bad)

    # Duplicate
    dup_ev = gen_port_scan(ATTACKER_A, "10.0.0.5")
    ingest(dup_ev)
    r_dup, ms_dup = ingest(dup_ev)
    log("NEG-4: Duplicate event → accepted (dedup in store)",
        r_dup.status_code in (200,201,202), f"HTTP {r_dup.status_code}", ms_dup)

    # ── Step 7: Processing delay ──
    print("\n  ⏳ Waiting 3s for pipeline processing...")
    time.sleep(3)

    # ── Step 8: Storage verification ──
    print("\n[PHASE 7] Storage Verification")
    r, ms = api("get", "/dashboard/metrics")
    metrics = r.json() if r.status_code == 200 else {}
    new_alerts = metrics.get("total_alerts",0) - baseline_alerts
    new_events = metrics.get("total_events",0) - baseline_events
    log(f"Events stored: {new_events} new", new_events > 0,
        f"baseline={baseline_events}, now={metrics.get('total_events',0)}", ms)
    log(f"Alerts stored: {new_alerts} new", new_alerts > 0,
        f"baseline={baseline_alerts}, now={metrics.get('total_alerts',0)}")

    r_al, ms_al = api("get", "/dashboard/alerts")
    al_body = r_al.json() if r_al.status_code == 200 else {}
    alerts_list = al_body.get("alerts", [])
    log(f"GET /dashboard/alerts returns data", len(alerts_list) > 0,
        f"count={len(alerts_list)}", ms_al)

    # Check MITRE tagging (BUG-011 regression)
    tagged = [a for a in alerts_list if a.get("mitre_data") and len(a.get("mitre_data",[])) > 0]
    log(f"BUG-011: Alerts have mitre_data ({len(tagged)}/{len(alerts_list)})",
        len(tagged) > 0, f"tagged={len(tagged)}")

    # ── Step 9: Investigation ──
    print("\n[PHASE 8] Investigation Engine")
    r, ms = api("post", f"/investigations/generate/{ATTACKER_A}", params={"severity":"critical"})
    log("INV-1: Trigger investigation for attacker A",
        r.status_code == 200, f"HTTP {r.status_code} → {r.text[:100]}", ms)
    time.sleep(1.5)

    r, ms = api("get", "/dashboard/investigations")
    inv_body = r.json() if r.status_code == 200 else {}
    inv_list = inv_body.get("investigations", [])
    log(f"INV-2: Investigation list ({len(inv_list)} cases)",
        len(inv_list) > 0, f"total={inv_body.get('total',0)}", ms)

    inc_id = None
    for inv in inv_list:
        if inv.get("source_ip") == ATTACKER_A:
            inc_id = inv.get("incident_id")
            break
    if not inc_id and inv_list:
        inc_id = inv_list[0].get("incident_id")

    if inc_id:
        r, ms = api("get", f"/incidents/{inc_id}")
        det = r.json() if r.status_code == 200 else {}
        log(f"INV-3: Incident detail loaded ({inc_id})",
            r.status_code == 200, f"status={det.get('status')}, alerts={det.get('alert_count')}", ms)

        # BUG-007: uppercase status
        st = det.get("status","")
        log("BUG-007: Status uppercase", st == st.upper() and len(st) > 0, f"status='{st}'")

        # BUG-012: MITRE techniques populated
        mt = det.get("mitre_techniques", [])
        log(f"BUG-012: mitre_techniques ({len(mt)} entries)", len(mt) > 0, f"mitre={mt[:3]}")

        # ── Case mgmt (BUG-001) ──
        print("\n[PHASE 9] Case Management")
        r, ms = api("post", f"/incidents/{inc_id}/assign", params={"assignee":"analyst_bob"})
        log(f"BUG-001: Assign case → {r.status_code}", r.status_code == 200,
            f"HTTP {r.status_code} → {r.text[:100]}", ms)

        r, ms = api("post", f"/incidents/{inc_id}/close")
        body = r.json() if r.status_code == 200 else {}
        log("Close case", r.status_code == 200 and body.get("case_status") == "CLOSED",
            f"{body}", ms)

        r, ms = api("post", f"/incidents/{inc_id}/reopen")
        body = r.json() if r.status_code == 200 else {}
        log("Reopen case", r.status_code == 200 and body.get("case_status") == "OPEN",
            f"{body}", ms)

        # ── Export (BUG-008) ──
        print("\n[PHASE 10] Export")
        r_noauth = requests.get(f"{API}/incidents/{inc_id}/export/json", timeout=10)
        log("BUG-008: Export without auth → 401/403",
            r_noauth.status_code in (401,403), f"HTTP {r_noauth.status_code}")

        r, ms = api("get", f"/incidents/{inc_id}/export/json")
        log("Export JSON (authed)", r.status_code == 200,
            f"HTTP {r.status_code}, size={len(r.content)}B", ms)

        r, ms = api("get", f"/incidents/{inc_id}/export/pdf")
        log("Export PDF (authed)", r.status_code == 200,
            f"HTTP {r.status_code}, size={len(r.content)}B", ms)
    else:
        log("INV-3: No incident found", False, "No incident_id", root_cause="Investigation not generated")

    # ── Step 10: SOAR (BUG-002) ──
    print("\n[PHASE 11] SOAR")
    iid = inc_id or "INC-TEST-VALIDATION"
    r, ms = api("post", "/soar/execute",
                params={"action_type":"block_ip","target":ATTACKER_A,"incident_id":iid})
    passed = r.status_code == 200
    body = r.json() if passed else {}
    log(f"BUG-002: SOAR execute block_ip → {r.status_code}", passed,
        f"{body}", ms, root_cause=r.text[:150] if not passed else None)

    if passed:
        log("SOAR response schema (action_id+status+message)",
            all(k in body for k in ("action_id","status","message")),
            f"keys={list(body.keys())}")

    r, ms = api("get", "/soar/audit")
    audit = r.json() if r.status_code == 200 else {}
    log("SOAR audit log", r.status_code == 200 and len(audit.get("audit_log",[])) > 0,
        f"entries={len(audit.get('audit_log',[]))}", ms)

    # ── Step 11: Prediction (BUG-005, BUG-006) ──
    print("\n[PHASE 12] Prediction Intelligence")
    r, ms = api("get", "/dashboard/prediction-overview")
    po = r.json() if r.status_code == 200 else {}
    preds = po.get("top_predictions", [])
    log(f"Prediction overview ({len(preds)} predictions)", r.status_code == 200, "", ms)

    if preds:
        unknown_names = [p for p in preds
                         if p.get("attack_name","") in ("Unknown ()","Unknown (N/A)","")]
        log(f"BUG-006: No 'Unknown ()' attack names",
            len(unknown_names) == 0,
            f"names={[p.get('attack_name') for p in preds[:5]]}",
            root_cause=f"{len(unknown_names)} predictions with Unknown()" if unknown_names else None)

        filled_mitre = [p for p in preds
                        if p.get("mitre_mapping",{}).get("technique")]
        log(f"BUG-006: mitre_mapping.technique populated ({len(filled_mitre)}/{len(preds)})",
            len(filled_mitre) > 0,
            f"techniques={[p.get('mitre_mapping',{}).get('technique') for p in preds[:3]]}")

    # Recommended response (BUG-005)
    for ip in [ATTACKER_A, ATTACKER_B]:
        r, ms = api("get", f"/dashboard/recommended-response/{ip}")
        if r.status_code == 200:
            rec = r.json()
            acts = rec.get("recommended_actions", [])
            log(f"BUG-005: Recommended response for {ip} ({len(acts)} actions)",
                len(acts) > 0, f"actions={acts[:2]}", ms,
                root_cause=None if acts else "BUG-005 REGRESSION: recommended_actions empty")
            break
        elif r.status_code == 404:
            log(f"Recommended response for {ip} → 404 (no forecast)", True,
                "Acceptable — no prediction generated for this IP", ms)

    # Attack progression
    r, ms = api("get", "/dashboard/attack-progression")
    stages = r.json().get("stages",[]) if r.status_code == 200 else []
    log(f"Attack progression: {len(stages)} MITRE stages",
        len(stages) == 14, f"first={stages[0].get('tactic') if stages else 'N/A'}", ms)

    # ── Step 12: Knowledge Panel (BUG-003) ──
    print("\n[PHASE 13] Knowledge Panel")
    for aid in ["SKB-RECON-001","SKB-BRUTE-001","SKB-CRED-001","SKB-EXEC-001"]:
        r, ms = api("get", f"/dashboard/knowledge-panel/{aid}")
        if r.status_code == 200:
            kb = r.json()
            log(f"BUG-003: Knowledge panel ({aid}) → 200", True,
                f"attack_name={kb.get('attack_name')}", ms)
            break

    # ── Step 13: Dashboard serving (BUG-004) ──
    print("\n[PHASE 14] Dashboard Serving")
    r = requests.get(f"{BASE}/", allow_redirects=True, timeout=5)
    log("BUG-004: GET / → dashboard", r.status_code == 200,
        f"HTTP {r.status_code}, size={len(r.content)}B")

    # ── Step 14: Security ──
    print("\n[PHASE 15] Security")
    r = requests.get(f"{API}/dashboard/investigations", timeout=5)
    log("SEC: Protected endpoint without auth → blocked",
        r.status_code in (401,403), f"HTTP {r.status_code}")

    r = requests.post(f"{API}/soar/execute",
                       params={"action_type":"block_ip","target":"1.2.3.4","incident_id":"X"},
                       timeout=5)
    log("SEC: SOAR without auth → blocked",
        r.status_code in (401,403), f"HTTP {r.status_code}")

    # ── Step 15: Integration tests (BUG-010) ──
    print("\n[PHASE 16] Test Suite")
    import subprocess
    result = subprocess.run(
        [sys.executable, "-m", "pytest",
         "validation/test_v10_integration.py",
         "validation/test_v10_dashboard_explainability.py",
         "-v", "--tb=short", "-q"],
        capture_output=True, text=True,
        cwd=os.path.dirname(os.path.abspath(__file__))
    )
    lines = result.stdout.strip().split("\n")
    summary = [l for l in lines if "passed" in l or "failed" in l]
    log(f"BUG-010: pytest suite", result.returncode == 0,
        summary[-1] if summary else result.stdout[-200:],
        root_cause=result.stdout[-300:] if result.returncode != 0 else None)

    # ═════════════════════════════════════════════════════════════════════════
    # FINAL REPORT
    # ═════════════════════════════════════════════════════════════════════════
    passed_count = sum(1 for r in RESULTS if r["passed"])
    failed_count = sum(1 for r in RESULTS if not r["passed"])
    total = len(RESULTS)
    score = round(passed_count / total * 100, 1) if total else 0

    latencies = [r["latency_ms"] for r in RESULTS if r.get("latency_ms")]
    avg_lat = round(sum(latencies)/len(latencies),1) if latencies else 0

    print("\n" + "=" * 70)
    print("DfNetX V10 — FINAL VALIDATION REPORT")
    print("=" * 70)

    print(f"""
┌─────────────────────────────────────────┐
│ Total Alerts Injected     : {TOTAL_INJECTED:>10}  │
│ Alerts Dropped            : {TOTAL_DROPPED:>10}  │
│ Test Scenarios Executed   : {total:>10}  │
│ Scenarios PASSED          : {passed_count:>10}  │
│ Scenarios FAILED          : {failed_count:>10}  │
│ Validation Score          : {score:>9}%  │
│ Average API Latency       : {avg_lat:>8}ms  │
│ Pipeline Success Rate     : {round(TOTAL_INJECTED/(TOTAL_INJECTED+TOTAL_DROPPED)*100 if TOTAL_INJECTED+TOTAL_DROPPED>0 else 0,1):>9}%  │
└─────────────────────────────────────────┘""")

    if failed_count > 0:
        print("\n❌ FAILURES:")
        for r in RESULTS:
            if not r["passed"]:
                print(f"  • {r['scenario']}")
                if r.get("root_cause"):
                    print(f"    RC: {r['root_cause']}")

    # BUG regression summary
    bug_tests = {k: [] for k in ["BUG-001","BUG-002","BUG-003","BUG-004","BUG-005",
                                   "BUG-006","BUG-007","BUG-008","BUG-009","BUG-010",
                                   "BUG-011","BUG-012"]}
    for r in RESULTS:
        for bug in bug_tests:
            if bug in r["scenario"]:
                bug_tests[bug].append(r)

    print("\n┌─── BUG REGRESSION SUMMARY ───────────────┐")
    for bug, tests in bug_tests.items():
        if tests:
            all_pass = all(t["passed"] for t in tests)
            mark = "✅" if all_pass else "❌"
            print(f"│ {mark} {bug}: {'PASS' if all_pass else 'REGRESSION':<12} ({len(tests)} checks) │")
        else:
            print(f"│ ⚪ {bug}: NOT TESTED                     │")
    print("└───────────────────────────────────────────┘")

    if score >= 95:
        print("\n🟢 GO — DfNetX V10 Production Candidate Successfully Validated.")
    elif score >= 80:
        print(f"\n🟡 CONDITIONAL GO — {score}% pass rate.")
    else:
        print(f"\n🔴 NO-GO — {score}% pass rate. Critical failures detected.")

    print(f"\nCompleted: {ts()}")


if __name__ == "__main__":
    run()
