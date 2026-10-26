"""
validation/test_security_hardening.py
Regression tests for the security fixes from the 398b671 security audit
(C1/H4/M1 route auth, C2/M4 path traversal, H1/L4 dashboard XSS + CSP,
H3 WebSocket auth, M3/L2 secret strength + constant-time compare, M5 Docker).

The tests run the real FastAPI app in-process with TestClient. They pin strong
credentials on the cached Settings object so they do not depend on the
caller's environment, and restore the original values afterwards.
"""
import os
import re
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient

from dfnetx_core.config.settings import get_settings

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

TEST_API_KEY = "sx-regression-api-key-7Qm2Lp9Vt4Rw8Zc1"  # 36 chars
TEST_JWT_SECRET = "sx-regression-jwt-secret-Hn3Kd8Wq5Tz1Bv6Mx0Pa7Ls4"  # 49 chars

_PATCHED = {
    "DFNETX_API_KEY": TEST_API_KEY,
    "JWT_SECRET_KEY": TEST_JWT_SECRET,
    "AUTH_ENABLED": True,
}
_MISSING = object()


@pytest.fixture(scope="module")
def strong_settings():
    settings = get_settings()
    saved = {k: settings.__dict__.get(k, _MISSING) for k in _PATCHED}
    for k, v in _PATCHED.items():
        setattr(settings, k, v)
    try:
        yield settings
    finally:
        for k, v in saved.items():
            if v is _MISSING:
                settings.__dict__.pop(k, None)
            else:
                setattr(settings, k, v)


@pytest.fixture(scope="module")
def app(strong_settings):
    import main
    return main.app


@pytest.fixture(scope="module")
def client(app):
    with TestClient(app, raise_server_exceptions=False) as c:
        yield c


def _auth():
    return {"X-API-Key": TEST_API_KEY}


def _jwt(role):
    from dfnetx_core.security.auth import create_access_token
    token = create_access_token({"sub": f"test-{role}", "role": role}, expires_delta=timedelta(minutes=5))
    return {"Authorization": f"Bearer {token}"}


# ── C1 / H4 / M1: every API route requires authentication ─────────────────────

PUBLIC_PATHS = {
    "/",
    "/ready",
    "/css/style.css",
    "/api/v1/admin/health",
    "/api/v1/admin/ready",
}


def _concrete(path):
    return re.sub(r"\{[^}]+\}", "x", path)


def test_every_non_public_route_rejects_anonymous_callers(client, app):
    spec = app.openapi()
    checked = 0
    open_routes = []
    for path, ops in sorted(spec["paths"].items()):
        if path in PUBLIC_PATHS:
            continue
        for method in ops:
            if method not in ("get", "post", "put", "delete", "patch"):
                continue
            r = client.request(method.upper(), _concrete(path), json={})
            checked += 1
            if r.status_code != 401:
                open_routes.append((method.upper(), path, r.status_code))
    assert checked > 60, f"route walk looks incomplete ({checked} checked)"
    assert open_routes == [], f"routes reachable without credentials: {open_routes}"


@pytest.mark.parametrize("path", [
    "/api/v1/audit/logs",
    "/api/v1/invalid/events",
    "/api/v1/trace/evt-1",
    "/api/v1/ingest/metrics",
    "/api/v1/connectors/health",
    "/metrics",
    "/api/v1/incidents/INC-1",
    "/api/v1/investigations/incidents",
    "/api/v1/predictions/forecast",
    "/api/v1/explainability/prediction/1.2.3.4",
    "/api/v1/knowledge/attacks",
    "/api/v1/rules/",
    "/api/v1/connectors/",
])
def test_sensitive_reads_need_auth_and_work_with_it(client, path):
    assert client.get(path).status_code == 401
    assert client.get(path, headers=_auth()).status_code != 401


def test_public_liveness_endpoints_stay_open(client):
    assert client.get("/ready").status_code == 200
    assert client.get("/api/v1/admin/ready").status_code == 200
    assert client.get("/api/v1/admin/health").status_code == 200
    assert client.get("/").status_code == 200
    assert client.get("/dashboard/index.html").status_code == 200


def test_docs_disabled_by_default(client):
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(path).status_code == 404, path


def test_cross_origin_bodyless_posts_fail_without_credentials(client):
    """M1: the CSRF vectors from the audit now hit the auth wall."""
    evil = {"Origin": "https://evil.example"}
    for path in (
        "/api/v1/connectors/abuseipdb/disable",
        "/api/v1/connectors/abuseipdb/enable",
        "/api/v1/incidents/INC-X/close",
        "/api/v1/incidents/INC-X/reopen",
        "/api/v1/investigations/generate/1.2.3.4",
        "/api/v1/connectors/enrich/1.2.3.4",
    ):
        assert client.post(path, headers=evil).status_code == 401, path


def test_rule_and_connector_writes_require_admin(client):
    analyst = _jwt("soc_analyst")
    read_only = _jwt("read_only")
    rule = {"rule": {"rule_name": "x"}}
    for hdrs in (analyst, read_only):
        assert client.post("/api/v1/rules/", json=rule, headers=hdrs).status_code == 403
        assert client.put("/api/v1/rules/some-rule", json=rule, headers=hdrs).status_code == 403
        assert client.delete("/api/v1/rules/some-rule", headers=hdrs).status_code == 403
        assert client.post("/api/v1/connectors/abuseipdb/disable", headers=hdrs).status_code == 403
        assert client.post("/api/v1/connectors/abuseipdb/enable", headers=hdrs).status_code == 403
    # Reads only need an authenticated user.
    assert client.get("/api/v1/rules/", headers=read_only).status_code == 200
    assert client.get("/api/v1/connectors/", headers=read_only).status_code == 200


def test_incident_and_investigation_writes_require_analyst(client):
    read_only = _jwt("read_only")
    assert client.post("/api/v1/incidents/INC-X/close", headers=read_only).status_code == 403
    assert client.post("/api/v1/investigations/generate/1.2.3.4", headers=read_only).status_code == 403
    analyst = _jwt("soc_analyst")
    r = client.post("/api/v1/investigations/generate/1.2.3.4", headers=analyst)
    assert r.status_code == 200, r.text


# ── C2: rule id path traversal + validator bypass ─────────────────────────────

def _valid_flat_rule(rule_id=None, name="Security regression rule"):
    rule = {
        "rule_name": name,
        "description": "Regression rule created by test_security_hardening",
        "category": "Authentication",
        "severity": "high",
        "confidence": 80,
        "base_risk_score": 60,
        "version": "1",
        "mitre_mapping": [{"tactic": "Credential Access", "technique_id": "T1110"}],
        "conditions": {"all": [{"field": "event_type", "operator": "equals", "value": "sec_regression_never_matches"}]},
        "recommended_actions": [{"step": 1, "action": "Investigate."}],
    }
    if rule_id is not None:
        rule["rule_id"] = rule_id
    return rule


@pytest.mark.parametrize("bad_id", [
    "../../../TRAVERSAL_PROOF",
    "..",
    ".hidden",
    "a/b",
    "a\\b",
    "x" * 65,
    "",
    "rule id with spaces",
])
def test_rule_create_rejects_unsafe_ids(client, strong_settings, bad_id):
    rule = _valid_flat_rule()
    rule["metadata"] = {"id": bad_id} if bad_id else {"id": "../x"}
    rule["metadata"].update({"name": rule["rule_name"], "description": "d",
                             "threat_category": "Authentication", "version": "1"})
    before = set(os.listdir(os.path.dirname(strong_settings.DATA_DIR.rstrip("/")) or "/"))
    r = client.post("/api/v1/rules/", json={"rule": rule}, headers=_auth())
    assert r.status_code == 400, r.text
    after = set(os.listdir(os.path.dirname(strong_settings.DATA_DIR.rstrip("/")) or "/"))
    assert not any(n.startswith("TRAVERSAL_PROOF") for n in after - before)


def test_rule_studio_never_writes_outside_rules_dir(tmp_path, monkeypatch):
    from dfnetx_core.rule_define_studio.studio import RuleStudio
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "data"))
    get_settings().ensure_dirs()
    studio = RuleStudio()
    rule = _valid_flat_rule(rule_id="../../escape")
    with pytest.raises(ValueError):
        studio.create_rule(rule)
    assert not (tmp_path / "escape.json").exists()
    with pytest.raises(ValueError):
        studio.get_rule("../../escape")
    with pytest.raises(ValueError):
        studio.update_rule("../escape", _valid_flat_rule())
    with pytest.raises(ValueError):
        studio.delete_rule("../escape")


def test_invalid_rules_are_rejected(client):
    # The schema only accepts UUIDv4 rule ids; a safe-charset id is still rejected.
    assert client.post("/api/v1/rules/", json={"rule": _valid_flat_rule(rule_id="not-a-uuid")},
                       headers=_auth()).status_code == 400
    # Missing every required field: the validator's (False, err) tuple must be honoured.
    r = client.post("/api/v1/rules/", json={"rule": {"rule_name": "incomplete"}}, headers=_auth())
    assert r.status_code == 400
    assert "validation failed" in r.text.lower()
    bad_type = _valid_flat_rule()
    bad_type["confidence"] = "high"
    assert client.post("/api/v1/rules/", json={"rule": bad_type}, headers=_auth()).status_code == 400


def test_valid_rule_crud_roundtrip_persists_loadable_rule(client):
    from dfnetx_core.threat_engine.rdf_runtime.rdf_validator import RDFValidator
    rule_id = "5ec0a11d-0000-4000-8000-000000000001"
    client.delete(f"/api/v1/rules/{rule_id}", headers=_auth())
    r = client.post("/api/v1/rules/", json={"rule": _valid_flat_rule(rule_id=rule_id)}, headers=_auth())
    assert r.status_code == 200, r.text
    stored = client.get(f"/api/v1/rules/{rule_id}", headers=_auth())
    assert stored.status_code == 200
    ok, err = RDFValidator().validate_dict(stored.json())
    assert ok, err  # what the API stores must pass the loader's schema

    r = client.put(f"/api/v1/rules/{rule_id}", json={"rule": _valid_flat_rule(name="Updated")}, headers=_auth())
    assert r.status_code == 200, r.text
    updated = client.get(f"/api/v1/rules/{rule_id}", headers=_auth()).json()
    assert updated["rule_name"] == "Updated" and updated["version"] == "2"
    assert RDFValidator().validate_dict(updated)[0]

    bad = _valid_flat_rule()
    bad["severity"] = 5
    assert client.put(f"/api/v1/rules/{rule_id}", json={"rule": bad}, headers=_auth()).status_code == 400
    assert client.delete(f"/api/v1/rules/{rule_id}", headers=_auth()).status_code == 200
    assert client.get(f"/api/v1/rules/{rule_id}", headers=_auth()).status_code == 404


def test_metadata_format_rule_is_stored_loadable(client):
    from dfnetx_core.threat_engine.rdf_runtime.rdf_validator import RDFValidator
    rule_id = "5ec0a11d-0000-4000-8000-000000000002"
    client.delete(f"/api/v1/rules/{rule_id}", headers=_auth())
    rule = {
        "metadata": {"id": rule_id, "name": "Meta rule", "description": "d",
                     "threat_category": "Authentication", "version": 3,
                     "mitre_attack": [{"tactic": "Credential Access", "technique_id": "T1110"}]},
        "threat_scoring": {"base_severity": "high", "confidence": 70, "default_risk_score": 40},
        "detection": {"conditions": {"all": [{"field": "event_type", "operator": "equals", "value": "never"}]}},
        "explanation": {"recommended_actions": [{"step": 1, "action": "Investigate."}]},
    }
    r = client.post("/api/v1/rules/", json={"rule": rule}, headers=_auth())
    assert r.status_code == 200, r.text
    stored = client.get(f"/api/v1/rules/{rule_id}", headers=_auth()).json()
    assert stored["metadata"]["version"] == "3"
    assert RDFValidator().validate_dict(stored)[0]
    assert client.delete(f"/api/v1/rules/{rule_id}", headers=_auth()).status_code == 200


# ── M4: PDF export report_type path traversal ─────────────────────────────────

@pytest.mark.parametrize("report_type", ["../../../../tmp/x", "executive/../../x", "nope"])
def test_pdf_export_rejects_unknown_report_type(client, report_type):
    r = client.get("/api/v1/incidents/INC-X/export/pdf", params={"report_type": report_type}, headers=_auth())
    assert r.status_code == 400, r.text


def test_safe_child_path_confines_to_base(tmp_path):
    from dfnetx_core.security.paths import safe_child_path
    assert safe_child_path(str(tmp_path), "a.pdf") == os.path.join(os.path.realpath(tmp_path), "a.pdf")
    for name in ("../a.pdf", "sub/a.pdf", "/etc/passwd"):
        with pytest.raises(ValueError):
            safe_child_path(str(tmp_path), name)
    (tmp_path / "link.json").symlink_to("/etc/hostname")
    with pytest.raises(ValueError):
        safe_child_path(str(tmp_path), "link.json")


# ── H3: WebSocket /ws/live requires a token and a trusted Origin ──────────────

def _ws_rejected(client, url, headers=None):
    from starlette.websockets import WebSocketDisconnect
    try:
        with client.websocket_connect(url, headers=headers or {}):
            return False
    except WebSocketDisconnect as exc:
        assert exc.code == 1008
        return True


def _ws_accepted(client, url, headers=None):
    with client.websocket_connect(url, headers=headers or {}):
        return True


def _bearer_token(role="read_only"):
    return _jwt(role)["Authorization"].split(" ", 1)[1]


def test_ws_rejects_missing_or_invalid_credentials(client):
    assert _ws_rejected(client, "/ws/live")
    assert _ws_rejected(client, "/ws/live?token=not-a-jwt")
    assert _ws_rejected(client, "/ws/live", headers={"X-API-Key": "wrong-key"})


def test_ws_accepts_jwt_query_token_and_api_key_header(client):
    assert _ws_accepted(client, f"/ws/live?token={_bearer_token()}")
    assert _ws_accepted(client, "/ws/live", headers={"X-API-Key": TEST_API_KEY})
    assert _ws_accepted(client, "/ws/live", headers={"Authorization": f"Bearer {_bearer_token()}"})


def test_ws_rejects_foreign_origin_even_with_valid_token(client):
    url = f"/ws/live?token={_bearer_token()}"
    assert _ws_rejected(client, url, headers={"Origin": "https://evil.example"})
    assert _ws_rejected(client, url, headers={"Origin": "http://testserver.evil.example"})
    assert _ws_accepted(client, url, headers={"Origin": "http://testserver"})


def test_ws_origin_allowlist_setting(client, monkeypatch):
    url = f"/ws/live?token={_bearer_token()}"
    monkeypatch.setenv("DFNETX_WS_ALLOWED_ORIGINS", "https://soc.example.com, https://other.example")
    assert _ws_accepted(client, url, headers={"Origin": "https://soc.example.com"})
    assert _ws_rejected(client, url, headers={"Origin": "https://evil.example"})


# ── H1 / L4 / L10: dashboard output encoding, no inline handlers, CSP + SRI ──

DASHBOARD = os.path.join(REPO_ROOT, "dashboard")


def _read(rel):
    with open(os.path.join(DASHBOARD, rel), encoding="utf-8") as fh:
        return fh.read()


def test_dashboard_has_no_inline_event_handlers():
    html = _read("index.html")
    assert not re.search(r"\son[a-z]+\s*=", html, re.I), "inline on* handler in index.html"
    for js in ("js/dashboard.js", "js/ws.js", "js/api.js", "js/charts.js"):
        assert not re.search(r"\son[a-z]+\s*=\s*[\"']", _read(js)), f"inline on* handler generated in {js}"
    assert "<script>" not in html.replace(" ", ""), "inline <script> block in index.html"


def test_chart_js_is_pinned_with_sri():
    html = _read("index.html")
    m = re.search(r'<script src="(https://cdn\.jsdelivr\.net/[^"]+)"\s+integrity="(sha384-[A-Za-z0-9+/=]+)"', html)
    assert m, "Chart.js must be loaded with an integrity attribute"
    assert "@4.4.1/" in m.group(1)
    from dfnetx_core.security.headers import CHART_JS_URL
    assert m.group(1) == CHART_JS_URL


# Field names that carry API/telemetry data into the alert, timeline, modal and
# feed renderers listed in the audit. Each interpolation must be wrapped.
_UNTRUSTED_FIELDS = (
    "source_ip", "affected_host", "rule_name", "label", "incident_id", "status",
    "assigned_analyst", "action_id", "action_type", "target", "mode", "technique_id",
    "predicted_stage", "current_stage", "campaign", "alert_id", "kind",
)


def test_dashboard_templates_escape_untrusted_fields():
    offenders = []
    for js in ("js/dashboard.js", "js/ws.js"):
        for n, line in enumerate(_read(js).splitlines(), 1):
            for expr in re.findall(r"\$\{([^}]*)\}", line):
                if any(re.search(rf"\.{f}\b", expr) for f in _UNTRUSTED_FIELDS):
                    if not re.match(r"\s*(escapeHtml|encodeURIComponent|getSeverityTag|getSourceTag|formatDateTime|formatTime)\(", expr) \
                            and "escapeHtml(" not in expr:
                        if "showToast" in line or "setTxt" in line:
                            continue  # rendered with textContent
                        if re.search(r"\?\s*'[^']*'\s*:\s*'[^']*'\s*$", expr):
                            continue  # ternary that only yields string literals
                        offenders.append(f"{js}:{n}: ${{{expr}}}")
    assert offenders == [], "unescaped interpolations:\n" + "\n".join(offenders)
    for reason in ("${r}", "${a}</li>", "${playbook}"):
        assert reason not in _read("js/dashboard.js")


def test_security_headers_and_csp_on_dashboard_and_api(client):
    for path in ("/", "/dashboard/index.html", "/js/dashboard.js", "/ready"):
        r = client.get(path)
        csp = r.headers.get("content-security-policy", "")
        assert "script-src 'self' https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.js" in csp, path
        assert "'unsafe-inline'" not in csp.split("script-src", 1)[1].split(";", 1)[0]
        assert "frame-ancestors 'none'" in csp and "object-src 'none'" in csp
        assert r.headers.get("x-content-type-options") == "nosniff"
        assert r.headers.get("x-frame-options") == "DENY"
    nginx = _read("nginx.conf")
    from dfnetx_core.security.headers import CONTENT_SECURITY_POLICY
    assert f'add_header Content-Security-Policy "{CONTENT_SECURITY_POLICY}" always;' in nginx
