"""C2 reproduction: benign single events -> alerts.  SYNTHETIC events, one per case.
Usage: python repro_c2.py <repo_root> <rules_source: repo|pack>
  repo = data/rule-repository as committed in <repo_root>; pack = default_pack.py written to an empty DATA_DIR.
Not evaluation evidence: a regression check for finding C2/C2b (see docs/DETECTION_ENGINE.md).
"""
import os, sys, json, tempfile, shutil, logging, collections
repo, src = sys.argv[1], sys.argv[2]
logging.disable(logging.CRITICAL)
d = tempfile.mkdtemp(); os.environ["DATA_DIR"] = d
os.environ.setdefault("DFNETX_API_KEY", "testkey"); os.environ.setdefault("JWT_SECRET_KEY", "x"*40)
sys.path.insert(0, repo); os.chdir(repo)
rules_dir = os.path.join(d, "rule-repository")
if src == "repo":
    shutil.copytree(os.path.join(repo, "data", "rule-repository"), rules_dir)
else:
    from dfnetx_core.rule_define_studio.default_pack import ensure_default_pack
    ensure_default_pack(rules_dir)
import io, contextlib
with contextlib.redirect_stdout(io.StringIO()):
    from dfnetx_core.threat_engine.engine import DfNetXThreatEngine
    eng = DfNetXThreatEngine(rules_dir=rules_dir, custom_rules_dir=os.path.join(d, "none"))
cases = [
 ("1 failed SSH login (benign typo)", {"event_type": "auth_failure", "src_ip": "10.0.0.21", "dest_ip": "10.0.0.5", "user": "alice"}),
 ("HTTPS to Google 142.250.183.14:443", {"event_type": "outbound_connection", "src_ip": "10.0.0.21", "dest_ip": "142.250.183.14", "dest_port": 443}),
 ("Suricata flow to file server :445", {"event_type": "flow", "src_ip": "10.0.0.21", "dest_ip": "10.0.0.10", "dest_port": 445, "proto": "TCP"}),
 ("Suricata flow admin RDP :3389", {"event_type": "flow", "src_ip": "10.0.0.2", "dest_ip": "10.0.0.30", "dest_port": 3389, "proto": "TCP"}),
 ("Single TCP connect attempt", {"event_type": "connection_attempt", "src_ip": "10.0.0.21", "dest_ip": "10.0.0.5", "dest_port": 22}),
 ("Single Kerberos TGS request", {"event_type": "ticket_request", "src_ip": "10.0.0.21", "dest_ip": "10.0.0.3", "user": "alice"}),
 ("Suricata alert: ET POLICY curl UA", {"event_type": "alert", "src_ip": "10.0.0.21", "dest_ip": "93.184.216.34", "dest_port": 80, "alert": {"signature": "ET POLICY curl User-Agent Outbound", "category": "Attempted Information Leak", "severity": 3}}),
 ("Suricata http GET /index.html (Firefox UA)", {"event_type": "http", "src_ip": "10.0.0.21", "dest_ip": "10.0.0.80", "dest_port": 80, "http": {"http_method": "GET", "url": "/index.html", "http_user_agent": "Mozilla/5.0 Firefox/131.0", "status": 200}}),
 ("Suricata fileinfo report.pdf", {"event_type": "fileinfo", "src_ip": "10.0.0.80", "dest_ip": "10.0.0.21", "fileinfo": {"filename": "report.pdf"}, "file": {"name": "report.pdf"}}),
 ("Wazuh rule lvl3: PAM login session opened", {"rule": {"id": "5501", "level": 3, "description": "PAM: Login session opened.", "groups": ["pam", "syslog"]}, "agent": {"id": "001", "name": "web01"}, "data": {"srcip": "10.0.0.21"}, "decoder": {"name": "pam"}}),
]
out = {}
with contextlib.redirect_stdout(io.StringIO()):
    for i, (name, ev) in enumerate(cases):
        ev = dict({"severity": "info"} if "rule" not in ev else {}, **ev); ev = dict(ev, event_id=f"repro-{src}-{i}", timestamp="2026-10-19T10:00:00Z")
        alerts = eng.process_scef_event(ev)
        out[name] = [(a["rule_name"], a["severity"]) for a in alerts]
print(f"rules source = {src} ({len(eng.registry.get_all_rules())} rules)")
for k, v in out.items():
    print(f"- {k}: {len(v)} alert(s) {v}")
