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
