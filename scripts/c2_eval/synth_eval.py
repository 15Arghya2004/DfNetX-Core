"""
SYNTHETIC labelled evaluation for finding C2 (NOT real telemetry; for design sanity-checking only).
Usage: python synth_eval.py <repo_root> <out_json> [--allowlist-beacon-dst IP]
  --allowlist-beacon-dst  operator variant: add a "none" exclusion for destination IP to rule ...004
                          (demonstrates the allow-list mechanism on the B10 monitoring agent; the
                          exclusion is written knowing the label, so it is NOT a detection result)
Generates deterministic (seed=7) benign + attack scenario instances, feeds them in event-time
order through DfNetXThreatEngine.process_scef_event (full pipeline), maps alerts back to the
labelled triggering event, and reports alert- and scenario-level metrics.
"""
import os, sys, json, random, tempfile, shutil, logging, io, contextlib, time, statistics, collections
from datetime import datetime, timezone, timedelta
repo, out_path = sys.argv[1], os.path.abspath(sys.argv[2])
allow_dst = sys.argv[sys.argv.index("--allowlist-beacon-dst") + 1] if "--allowlist-beacon-dst" in sys.argv else None
logging.disable(logging.CRITICAL)
d = tempfile.mkdtemp(); os.environ["DATA_DIR"] = d
os.environ.setdefault("DFNETX_API_KEY", "testkey"); os.environ.setdefault("JWT_SECRET_KEY", "x" * 40)
sys.path.insert(0, repo); os.chdir(repo)
rules_dir = os.path.join(d, "rule-repository")
shutil.copytree(os.path.join(repo, "data", "rule-repository"), rules_dir)   # rules as committed in that tree
os.environ["DFNETX_THRESHOLD_REPLAY"] = "0"   # fresh DATA_DIR anyway; keep runs independent
if allow_dst:
    _p = os.path.join(rules_dir, "00000000-0000-4000-8000-000000000004.json")
    _r = json.load(open(_p))
    _r["conditions"].setdefault("none", []).append({"field": "destination.ip", "operator": "in", "value": [allow_dst]})
    json.dump(_r, open(_p, "w"), indent=4)

rng = random.Random(7)
T0 = datetime(2026, 10, 19, 8, 0, 0, tzinfo=timezone.utc)   # was 2026-10-26 08:00 (prototype run); moved to the past
events, label = [], {}   # label[event_id] = (instance_id, cls, expected_rule_names)
instances = {}           # instance_id -> (cls, scenario, expected)

def add(inst, cls, scen, expected, t_off, ev):
    instances.setdefault(inst, (cls, scen, tuple(expected)))
    eid = f"syn-{len(events):06d}"
    ev = dict(ev); ev.setdefault("severity", "info")
    ev["event_id"] = eid
    ev["timestamp"] = (T0 + timedelta(seconds=t_off)).isoformat().replace("+00:00", "Z")
    events.append((t_off, ev)); label[eid] = inst

def ip(net, i): return f"{net}.{i}"
H = 7200  # 2h horizon
# ---------------- benign ----------------
for u in range(50):                                   # B1 occasional typos
    for k in range(rng.choice([1, 1, 2])):
        add(f"B1-typo-{u}", "benign", "B1 failed-login typo", [], rng.uniform(0, H),
            {"event_type": "auth_failure", "src_ip": ip("10.1.0", 10 + u), "dest_ip": "10.0.0.5", "user": f"user{u}"})
pub = ["142.250.183.14", "142.250.70.46", "151.101.1.69", "104.16.132.229", "13.107.42.14", "52.84.12.9"]
for h in range(30):                                   # B2 web browsing (Poisson arrivals)
    t = rng.uniform(0, 600)
    for k in range(20):
        t += rng.expovariate(1 / 240)
        add(f"B2-web-{h}", "benign", "B2 HTTPS browsing", [], t,
            {"event_type": "outbound_connection", "src_ip": ip("10.2.0", 10 + h), "dest_ip": rng.choice(pub), "dest_port": 443})
for c in range(40):                                   # B3 file-server access
    for k in range(rng.randint(2, 6)):
        add(f"B3-smb-{c}", "benign", "B3 SMB to file servers", [], rng.uniform(0, H),
            {"event_type": "flow", "src_ip": ip("10.3.0", 10 + c), "dest_ip": rng.choice(["10.0.0.10", "10.0.0.11"]), "dest_port": 445, "proto": "TCP"})
for a in range(2):                                    # B4 admin RDP
    for k in range(rng.randint(2, 5)):
        add(f"B4-rdp-{a}", "benign", "B4 admin RDP", [], rng.uniform(0, H),
            {"event_type": "flow", "src_ip": ip("10.4.0", 10 + a), "dest_ip": ip("10.0.1", rng.randint(1, 3)), "dest_port": 3389, "proto": "TCP"})
for u in range(40):                                   # B5 normal Kerberos
    for k in range(rng.randint(1, 3)):
        add(f"B5-krb-{u}", "benign", "B5 normal TGS", [], rng.uniform(0, H),
            {"event_type": "ticket_request", "src_ip": ip("10.5.0", 10 + u), "dest_ip": "10.0.0.3", "user": f"user{u}",
             "service_name": rng.choice(["cifs/fs01", "http/intranet"])})
for k in range(100):                                  # B6 normal HTTP
    add(f"B6-http-{k % 20}", "benign", "B6 normal HTTP GET", [], rng.uniform(0, H),
        {"event_type": "http", "src_ip": ip("10.6.0", 10 + k % 20), "dest_ip": "10.0.0.80", "dest_port": 80,
         "http": {"http_method": "GET", "url": rng.choice(["/index.html", "/static/app.js", "/images/logo.png", "/news?id=3"]),
                  "http_user_agent": "Mozilla/5.0 Firefox/131.0", "status": 200}})
for k in range(30):                                   # B7 benign file transfers
    fn = rng.choice(["report.pdf", "photo.jpg", "data.csv"])
    add(f"B7-file-{k % 10}", "benign", "B7 fileinfo non-exe", [], rng.uniform(0, H),
        {"event_type": "fileinfo", "src_ip": "10.0.0.80", "dest_ip": ip("10.7.0", 10 + k % 10), "fileinfo": {"filename": fn}})
for k in range(50):                                   # B8 Wazuh low-level
    add(f"B8-wazuh-{k % 10}", "benign", "B8 Wazuh lvl3 PAM", [], rng.uniform(0, H),
        {"rule": {"id": "5501", "level": 3, "description": "PAM: Login session opened.", "groups": ["pam", "syslog"]},
         "agent": {"id": "001", "name": "web01"}, "data": {"srcip": ip("10.8.0", 10 + k % 10)}, "decoder": {"name": "pam"}})
for k in range(20):                                   # B9 Suricata POLICY alerts (informational)
    add(f"B9-policy-{k % 5}", "benign", "B9 Suricata POLICY alert", [], rng.uniform(0, H),
        {"event_type": "alert", "src_ip": ip("10.9.0", 10 + k % 5), "dest_ip": "93.184.216.34", "dest_port": 80,
         "alert": {"signature": "ET POLICY curl User-Agent Outbound", "category": "Attempted Information Leak", "severity": 3}})
for m in range(2):                                    # B10 HARD NEGATIVE: monitoring agent, exactly periodic
    for k in range(60):
        add(f"B10-monitor-{m}", "benign", "B10 periodic monitoring agent (hard negative)", [], 30 + m + k * 60,
            {"event_type": "outbound_connection", "src_ip": ip("10.10.0", 10 + m), "dest_ip": "10.0.0.50", "dest_port": 9100})
for c in range(10):                                   # B11 client using a few ports on one server
    for p in rng.sample([22, 80, 443, 8080, 5432], 3):
        add(f"B11-ports-{c}", "benign", "B11 few ports one server", [], rng.uniform(0, H),
            {"event_type": "connection_attempt", "src_ip": ip("10.11.0", 10 + c), "dest_ip": "10.0.0.60", "dest_port": p})
# ---------------- attacks ----------------
for a in range(3):                                    # A1 SSH brute force
    t = rng.uniform(600, 6000)
    for k in range(30):
        add(f"A1-bf-{a}", "attack", "A1 brute force burst", ["Brute Force Authentication"], t + k * 4,
            {"event_type": "auth_failure", "src_ip": ip("203.0.113", 10 + a), "dest_ip": "10.0.0.5", "user": "root"})
for a in range(2):                                    # A2 vertical port scan
    t = rng.uniform(600, 6000)
    for k, p in enumerate(rng.sample(range(1, 1024), 100)):
        add(f"A2-scan-{a}", "attack", "A2 vertical port scan", ["Network Port Scan"], t + k * 0.2,
            {"event_type": "connection_attempt", "src_ip": ip("203.0.113", 50 + a), "dest_ip": "10.0.0.60", "dest_port": p})
for a in range(3):                                    # A3 beacon 60s +-5%
    t = rng.uniform(0, 600)
    for k in range(30):
        t += 60 * rng.uniform(0.95, 1.05)
        add(f"A3-beacon-{a}", "attack", "A3 C2 beacon (5% jitter)", ["C2 Beaconing Activity"], t,
            {"event_type": "outbound_connection", "src_ip": ip("10.20.0", 10 + a), "dest_ip": ip("198.51.100", 10 + a), "dest_port": 443})
for a in range(2):                                    # A4 SMB fan-out
    t = rng.uniform(600, 6000)
    for k in range(25):
        add(f"A4-smbfan-{a}", "attack", "A4 SMB fan-out", ["Lateral Movement via SMB"], t + k * 7,
            {"event_type": "flow", "src_ip": ip("10.30.0", 10 + a), "dest_ip": ip("10.0.2", 10 + k), "dest_port": 445, "proto": "TCP"})
t = rng.uniform(600, 6000)                            # A5 RDP fan-out
for k in range(8):
    add("A5-rdpfan-0", "attack", "A5 RDP fan-out", ["RDP Abuse"], t + k * 30,
        {"event_type": "flow", "src_ip": "10.31.0.10", "dest_ip": ip("10.0.3", 10 + k), "dest_port": 3389, "proto": "TCP"})
for a in range(2):                                    # A6 Kerberoasting
    t = rng.uniform(600, 6000)
    for k in range(12):
        add(f"A6-kerb-{a}", "attack", "A6 Kerberoasting", ["Kerberoasting"], t + k * 3,
            {"event_type": "ticket_request", "src_ip": ip("10.32.0", 10 + a), "dest_ip": "10.0.0.3", "user": f"svc_victim{a}",
             "service_name": f"MSSQLSvc/db{k}:1433"})
for k in range(5):                                    # A7 web attack
    add(f"A7-web-{k}", "attack", "A7 XSS/SQLi URI", ["Suricata Web Application Attack"], rng.uniform(0, H),
        {"event_type": "http", "src_ip": ip("203.0.113", 100 + k), "dest_ip": "10.0.0.80", "dest_port": 80,
         "http": {"http_method": "GET", "url": "/search?q=<script>alert(1)</script>", "http_user_agent": "Mozilla/5.0", "status": 200}})
for k in range(5):                                    # A8 scanner UA
    add(f"A8-nikto-{k}", "attack", "A8 scanner user-agent", ["Suricata Network Scanner Detection"], rng.uniform(0, H),
        {"event_type": "http", "src_ip": ip("203.0.113", 120 + k), "dest_ip": "10.0.0.80", "dest_port": 80,
         "http": {"http_method": "GET", "url": "/admin", "http_user_agent": "Mozilla/5.00 (Nikto/2.1.6)", "status": 404}})
for k in range(30):                                   # A9 EVASION: low-and-slow brute force (1 / 4 min)
    add("A9-slowbf-0", "attack", "A9 low-and-slow brute force (evasion)", ["Brute Force Authentication", "Low-and-Slow Brute Force Authentication"], 60 + k * 240,
        {"event_type": "auth_failure", "src_ip": "203.0.113.200", "dest_ip": "10.0.0.5", "user": "admin"})
t = 100                                               # A10 EVASION: beacon with 50% jitter
for k in range(30):
    t += 120 * rng.uniform(0.5, 1.5)
    add("A10-jitterbeacon-0", "attack", "A10 C2 beacon 50% jitter (evasion)", ["C2 Beaconing Activity"], t,
        {"event_type": "outbound_connection", "src_ip": "10.21.0.10", "dest_ip": "198.51.100.200", "dest_port": 443})

events.sort(key=lambda x: x[0])
with contextlib.redirect_stdout(io.StringIO()):
    from dfnetx_core.threat_engine.engine import DfNetXThreatEngine
    eng = DfNetXThreatEngine(rules_dir=rules_dir, custom_rules_dir=os.path.join(d, "none"))
alerts, lat = [], []
with contextlib.redirect_stdout(io.StringIO()):
    for _, ev in events:
        t1 = time.perf_counter()
        res = eng.process_scef_event(ev)
        lat.append((time.perf_counter() - t1) * 1000)
        for a in res:
            alerts.append((a["rule_name"], a["_trace"]["canonical_event_id"], bool(a.get("_suppressed"))))

inst_alerts = collections.defaultdict(list)
for rn, eid, _ in alerts:
    inst_alerts[label.get(eid, "?")].append(rn)
PASS_THROUGH = {"Suricata NIDS Signature Alert", "Wazuh High-Level Security Alert"}  # sensor pass-through rules
tp_alerts = sum(1 for rn, eid, _ in alerts if instances[label[eid]][0] == "attack" and rn in instances[label[eid]][2])
wrongrule = sum(1 for rn, eid, _ in alerts if instances[label[eid]][0] == "attack" and rn not in instances[label[eid]][2])
fp_alerts = sum(1 for rn, eid, _ in alerts if instances[label[eid]][0] == "benign")
fp_alerts_np = sum(1 for rn, eid, _ in alerts if instances[label[eid]][0] == "benign" and rn not in PASS_THROUGH)
att = [i for i, v in instances.items() if v[0] == "attack"]
ben = [i for i, v in instances.items() if v[0] == "benign"]
detected = [i for i in att if any(r in instances[i][2] for r in inst_alerts.get(i, []))]
ben_alerted = [i for i in ben if inst_alerts.get(i)]
ben_alerted_np = [i for i in ben if any(r not in PASS_THROUGH for r in inst_alerts.get(i, []))]
TP, FN = len(detected), len(att) - len(detected)
FP, TN = len(ben_alerted_np), len(ben) - len(ben_alerted_np)
prec = TP / (TP + FP) if TP + FP else 0.0
rec = TP / (TP + FN) if TP + FN else 0.0
res = {
  "SYNTHETIC": True, "NOT_EVALUATION_EVIDENCE": "generator and thresholds were designed by the same author", "seed": 7,
  "allowlist_beacon_dst": allow_dst, "events": len(events), "benign_events": sum(1 for e in label.values() if instances[e][0] == "benign"),
  "attack_instances": len(att), "benign_instances": len(ben),
  "alerts_total": len(alerts), "alerts_true_positive_rule": tp_alerts, "alerts_attack_wrong_rule": wrongrule,
  "alerts_on_benign": fp_alerts, "alerts_on_benign_excl_passthrough": fp_alerts_np,
  "alert_precision": round(tp_alerts / len(alerts), 4) if alerts else None,
  "instance_level": {"TP": TP, "FN": FN, "FP_excl_passthrough": FP, "TN": TN,
                     "precision": round(prec, 4), "recall": round(rec, 4),
                     "f1": round(2 * prec * rec / (prec + rec), 4) if prec + rec else 0.0,
                     "fpr": round(FP / (FP + TN), 4),
                     "benign_instances_with_any_alert_incl_passthrough": len(ben_alerted)},
  "per_scenario": {},
  "latency_ms_per_event": {"mean": round(statistics.mean(lat), 3), "p50": round(statistics.median(lat), 3),
                           "p95": round(sorted(lat)[int(0.95 * len(lat))], 3), "max": round(max(lat), 3)},
}
sc = collections.defaultdict(lambda: {"instances": 0, "detected_or_alerted": 0, "alerts": 0, "rules": collections.Counter()})
for i, (cls, scen, exp) in instances.items():
    s = sc[f"[{cls}] {scen}"]; s["instances"] += 1
    al = inst_alerts.get(i, [])
    s["alerts"] += len(al); s["rules"].update(al)
    if cls == "attack":
        s["detected_or_alerted"] += any(r in exp for r in al)
    else:
        s["detected_or_alerted"] += bool(al)
res["per_scenario"] = {k: {**v, "rules": dict(v["rules"])} for k, v in sorted(sc.items())}
json.dump(res, open(out_path, "w"), indent=2)
print(json.dumps({k: v for k, v in res.items() if k != "per_scenario"}, indent=1))
for k, v in res["per_scenario"].items():
    print(f"{k:55s} inst={v['instances']:3d} hit={v['detected_or_alerted']:3d} alerts={v['alerts']:5d} {v['rules']}")
