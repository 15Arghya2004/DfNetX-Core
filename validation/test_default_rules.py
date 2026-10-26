"""
Default rule pack: single source of truth + behaviour of the rewritten rules.

``dfnetx_core/rule_define_studio/default_pack.py`` (DEFAULT_RULES) is the
single source of truth. ``data/rule-repository/`` is generated from it with
``python -m dfnetx_core.rule_define_studio.default_pack --export data/rule-repository``;
the consistency tests below fail if the two diverge.
"""
import copy
import json
import os
from datetime import datetime, timedelta, timezone

import pytest

from dfnetx_core.rule_define_studio.default_pack import DEFAULT_RULES, ensure_default_pack, render_rule
from dfnetx_core.threat_engine.correlation.threshold_engine import ThresholdEngine
from dfnetx_core.threat_engine.rdf_runtime.rdf_cache import RDFRuleCache
from dfnetx_core.threat_engine.rdf_runtime.rdf_executor import RDFExecutor
from dfnetx_core.threat_engine.rdf_runtime.rdf_loader import RDFLoader
from dfnetx_core.threat_engine.rdf_runtime.rdf_validator import RDFValidator

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO_RULES = os.path.join(REPO_ROOT, "data", "rule-repository")
T0 = datetime(2026, 1, 15, 10, 0, 0, tzinfo=timezone.utc)
BY_SUFFIX = {r["rule_id"][-3:]: r for r in DEFAULT_RULES}


def ts(sec):
    return (T0 + timedelta(seconds=sec)).isoformat().replace("+00:00", "Z")


def rule(suffix):
    return copy.deepcopy(BY_SUFFIX[suffix])   # matching caches compiled sets on the rule dict


def executor():
    return RDFExecutor(threshold_engine=ThresholdEngine(RDFRuleCache()))


def run(ex, r, events):
    return [ex.execute_rule(e, r)[0] for e in events]


def conn(sec, src, dst, port, etype="flow"):
    return {"event_type": etype, "timestamp": ts(sec), "source": {"ip": src}, "destination": {"ip": dst, "port": port}}


# ------------------------------------------------------- source of truth
def test_default_rules_are_valid_and_unique():
    v = RDFValidator()
    assert len({r["rule_id"] for r in DEFAULT_RULES}) == len(DEFAULT_RULES)
    for r in DEFAULT_RULES:
        ok, err = v.validate_dict(r)
        assert ok, (r["rule_id"], err)


def test_repository_files_are_generated_from_default_pack():
    expected = {f"{r['rule_id']}.json": render_rule(r) for r in DEFAULT_RULES}
    on_disk = {n for n in os.listdir(REPO_RULES) if n.endswith(".json")}
    assert on_disk == set(expected), "data/rule-repository has extra or missing default rule files; re-export it"
    for name, text in expected.items():
        with open(os.path.join(REPO_RULES, name), encoding="utf-8", newline="") as f:
            assert f.read() == text, f"{name} differs from DEFAULT_RULES; run default_pack --export data/rule-repository"


def test_loader_sees_identical_rules_from_repo_and_pack(tmp_path):
    schema = os.path.join(REPO_ROOT, "dfnetx_core", "threat_engine", "schemas", "rdf_schema.json")
    ensure_default_pack(str(tmp_path))
    from_pack = RDFLoader([str(tmp_path)], schema).load_all_rules()
    from_repo = RDFLoader([REPO_RULES], schema).load_all_rules()
    assert len(from_repo) == len(DEFAULT_RULES)
    assert json.dumps(from_pack, sort_keys=True, default=str) == json.dumps(from_repo, sort_keys=True, default=str)


def test_ensure_default_pack_upgrades_older_installs_and_keeps_newer(tmp_path):
    old = dict(rule("001"), version="1", conditions={"all": [{"field": "event_type", "operator": "in",
                                                               "value": ["auth_failure", "alert", "wazuh_alert"]}]})
    old.pop("thresholds")
    (tmp_path / f"{old['rule_id']}.json").write_text(json.dumps(old))
    local = dict(rule("004"), version="99")          # operator-pinned local edit
    (tmp_path / f"{local['rule_id']}.json").write_text(json.dumps(local))
    ensure_default_pack(str(tmp_path))
    upgraded = json.loads((tmp_path / f"{old['rule_id']}.json").read_text())
    assert upgraded["version"] == "3" and "thresholds" in upgraded
    assert json.loads((tmp_path / f"{local['rule_id']}.json").read_text())["version"] == "99"


def test_no_rule_relabels_generic_sensor_alerts():
    """alert / wazuh_alert may only be matched by the pass-through and signature-specific rules."""
    allowed = {"023", "025", "026", "029"}
    for r in DEFAULT_RULES:
        blob = json.dumps(r["conditions"], default=str)
        if '"alert"' in blob or '"wazuh_alert"' in blob:
            assert r["rule_id"][-3:] in allowed, r["rule_name"]


def test_changed_rules_are_version_3():
    stateful = [r for r in DEFAULT_RULES if "thresholds" in r]
    assert stateful and all(r["version"] == "3" for r in stateful)


def test_rule_08_is_discovery():
    r = rule("008")
    assert r["mitre_mapping"] == [{"tactic": "Discovery", "technique_id": "T1033"}]
    assert r["rule_name"] == "Discovery Command Burst"


# -------------------------------------------------------------- behaviour
def auth_fail(sec, src="203.0.113.9", dst="10.0.0.5"):
    return {"event_type": "auth_failure", "timestamp": ts(sec), "source": {"ip": src}, "destination": {"ip": dst}}


def test_brute_force_single_failure_silent_burst_alerts_once():
    ex, r = executor(), rule("001")
    assert ex.execute_rule(auth_fail(0, src="10.1.1.1"), r)[0] is False
    out = run(ex, r, [auth_fail(i) for i in range(30)])
    assert out.count(True) == 1 and out.index(True) == 4


def test_brute_force_matches_wazuh_authentication_failed_group():
    ex, r = executor(), rule("001")
    wz = lambda s: {"event_type": "wazuh_alert", "timestamp": ts(s), "source": {"ip": "10.9.9.9"},
                    "raw_event": {"rule": {"groups": ["syslog", "sshd", "authentication_failed"]}}}
    assert run(ex, r, [wz(i) for i in range(5)]).count(True) == 1
    benign = lambda s: {"event_type": "wazuh_alert", "timestamp": ts(s), "source": {"ip": "10.9.9.8"},
                        "raw_event": {"rule": {"groups": ["pam", "syslog"]}}}
    assert not any(run(ex, r, [benign(i) for i in range(20)]))


def test_low_and_slow_brute_force_rule_30():
    ex = executor()
    fast, slow = rule("001"), rule("030")
    events = [auth_fail(60 + k * 240, src="203.0.113.200") for k in range(30)]   # 1 attempt / 4 min
    assert not any(run(ex, fast, events))
    assert run(ex, slow, events).count(True) == 1
    typos = [auth_fail(k * 1800, src="10.1.0.7") for k in range(3)]
    assert not any(run(ex, slow, typos))


def test_port_scan_distinct_ports():
    ex, r = executor(), rule("002")
    assert not any(run(ex, r, [conn(i, "10.11.0.1", "10.0.0.60", p) for i, p in enumerate([22, 80, 443] * 10)]))
    assert run(ex, r, [conn(i * 0.2, "203.0.113.50", "10.0.0.60", 1000 + i) for i in range(100)]).count(True) == 1


def test_smb_and_rdp_fan_out():
    ex = executor()
    smb, rdp = rule("009"), rule("018")
    assert not any(run(ex, smb, [conn(i, "10.3.0.1", "10.0.0.10", 445) for i in range(50)]))
    assert run(ex, smb, [conn(i * 7, "10.30.0.1", f"10.0.2.{i}", 445) for i in range(25)]).count(True) == 1
    assert not any(run(ex, rdp, [conn(i * 60, "10.4.0.1", f"10.0.1.{i % 3}", 3389) for i in range(10)]))
    assert run(ex, rdp, [conn(i * 30, "10.31.0.1", f"10.0.3.{i}", 3389) for i in range(8)]).count(True) == 1


def test_kerberoasting_distinct_spns():
    ex, r = executor(), rule("019")
    tgs = lambda s, src, spn: {"event_type": "ticket_request", "timestamp": ts(s), "source": {"ip": src},
                               "raw_event": {"service_name": spn}}
    assert not any(run(ex, r, [tgs(i, "10.5.0.1", ["cifs/fs01", "http/intranet"][i % 2]) for i in range(20)]))
    assert run(ex, r, [tgs(i * 3, "10.32.0.1", f"MSSQLSvc/db{i}:1433") for i in range(12)]).count(True) == 1


def test_beaconing_periodic_vs_browsing():
    ex, r = executor(), rule("004")
    assert run(ex, r, [conn(60 * i, "10.20.0.1", "198.51.100.1", 443, "outbound_connection") for i in range(30)]).count(True) == 1
    irregular = [0, 5, 200, 230, 900, 1000, 1500, 1520, 2400, 3000, 3050, 3500]
    assert not any(run(ex, r, [conn(s, "10.2.0.1", "142.250.183.14", 443, "outbound_connection") for s in irregular]))


def test_ids_c2_signature_rule_29():
    ex, r = executor(), rule("029")
    alert = lambda sig, cat: {"event_type": "alert", "timestamp": ts(0), "threat": {"signature": sig, "category": cat}}
    assert ex.execute_rule(alert("ET MALWARE Meterpreter stage", "A Network Trojan was detected"), r)[0] is True
    assert ex.execute_rule(alert("ET POLICY curl User-Agent Outbound", "Attempted Information Leak"), r)[0] is False


def test_beaconing_no_longer_fires_on_ids_alerts():
    ex, r = executor(), rule("004")
    alert = {"event_type": "alert", "timestamp": ts(0), "threat": {"signature": "ET MALWARE Meterpreter", "category": "trojan"},
             "source": {"ip": "10.0.0.21"}, "destination": {"ip": "93.184.216.34", "port": 80}}
    assert ex.execute_rule(alert, r)[0] is False


def test_discovery_burst_rule_08():
    ex, r = executor(), rule("008")
    proc = lambda s, name, host="ws01": {"event_type": "process", "timestamp": ts(s), "source": {"hostname": host},
                                         "user": {"name": "bob"}, "process": {"name": name}}
    assert not any(run(ex, r, [proc(i * 60, "whoami.exe") for i in range(10)]))     # admin habit
    assert run(ex, r, [proc(0, "whoami.exe", "ws02"), proc(5, "net.exe", "ws02"), proc(9, "nltest.exe", "ws02")]) == [False, False, True]


def test_web_attack_benign_get_vs_injection():
    ex, r = executor(), rule("022")
    http = lambda uri, src="10.6.0.1": {"event_type": "http", "timestamp": ts(0), "source": {"ip": src},
                                         "destination": {"ip": "10.0.0.80"}, "http": {"uri": uri}}
    assert ex.execute_rule(http("/index.html"), r)[0] is False
    assert ex.execute_rule(http("/selection/executive-summary.html"), r)[0] is False   # 'select'/'exec' substrings
    assert ex.execute_rule(http("/item?id=1%20UNION%20SELECT%20password%20FROM%20users", "203.0.113.1"), r)[0] is True
    assert ex.execute_rule(http("/search?q=<script>alert(1)</script>", "203.0.113.2"), r)[0] is True


def test_pass_through_ids_alerts_are_deduplicated():
    ex, r = executor(), rule("023")
    alert = lambda s, sig: {"event_type": "alert", "timestamp": ts(s), "source": {"ip": "10.9.0.1"},
                            "destination": {"ip": "93.184.216.34"}, "threat": {"signature": sig}}
    out = run(ex, r, [alert(i * 10, "ET POLICY curl UA") for i in range(10)])
    assert out.count(True) == 1
    assert ex.execute_rule(alert(20, "ET SCAN Nmap"), r)[0] is True        # different signature -> own key


def test_wazuh_rootcheck_requires_rootcheck_or_syscheck_group():
    ex, r = executor(), rule("026")
    wz = lambda groups: {"event_type": "wazuh_alert", "timestamp": ts(0), "threat": {"category": groups[0]},
                         "raw_event": {"rule": {"groups": groups}}}
    assert ex.execute_rule(wz(["pam", "syslog"]), r)[0] is False
    assert ex.execute_rule(wz(["ossec", "syscheck", "syscheck_entry_modified"]), r)[0] is True


@pytest.mark.parametrize("cmd,expected", [
    ("powershell.exe -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBi", True),
    ("powershell -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBi", True),
    ("pwsh /e SQBFAFgAIAAoAE4AZQB3AC0ATwBi", True),
    ("powershell.exe -ExecutionPolicy Bypass -File backup.ps1", False),
    ("perl -e print_hello_world_example", False),
])
def test_powershell_encoded_command_variants(cmd, expected):
    ex, r = executor(), rule("005")
    ev = {"event_type": "process", "timestamp": ts(0), "source": {"hostname": "ws01"}, "process": {"command_line": cmd}}
    assert ex.execute_rule(ev, r)[0] is expected


def test_scheduled_task_query_vs_create():
    ex, r = executor(), rule("012")
    p = lambda cmd: {"event_type": "process", "process": {"name": "schtasks.exe", "command_line": cmd}}
    assert ex.execute_rule(p("schtasks.exe /query /fo LIST"), r)[0] is False
    assert ex.execute_rule(p("schtasks.exe /create /tn x /tr evil.exe"), r)[0] is True


def test_exfiltration_sums_chunks():
    ex, r = executor(), rule("007")
    chunk = lambda s: {"event_type": "zeek_conn", "timestamp": ts(s), "source": {"ip": "10.0.0.21"},
                       "destination": {"ip": "198.51.100.9"}, "network": {"bytes_out": 60_000_000}}
    out = run(ex, r, [chunk(i * 60) for i in range(12)])          # 12 x 60 MB in 12 min
    assert out.index(True) == 8 and out.count(True) == 1
