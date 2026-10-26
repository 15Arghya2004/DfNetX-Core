"""
dfnetx_core/security/headers.py
Security response headers for the API and the bundled dashboard.

The Content-Security-Policy allows scripts only from this origin plus the one
pinned Chart.js file (which index.html also loads with Subresource Integrity).
No inline scripts or event handlers are allowed; the dashboard binds its
handlers in JS. Inline styles stay allowed because the dashboard markup uses
style attributes; style injection is not script execution.

The Swagger/ReDoc pages (only served when DFNETX_ENABLE_DOCS=true) load their
own CDN assets and inline bootstrap script, so the CSP is not applied there.
dashboard/nginx.conf sends the same policy when nginx serves the dashboard.
"""

CHART_JS_URL = "https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.js"

CONTENT_SECURITY_POLICY = "; ".join([
    "default-src 'self'",
    f"script-src 'self' {CHART_JS_URL}",
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data:",
    "font-src 'self' data:",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
])

SECURITY_HEADERS = [
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
]

_DOCS_PREFIXES = ("/docs", "/redoc")


class SecurityHeadersMiddleware:
    """Pure ASGI middleware (safe for streaming/file responses; ignores WebSockets)."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        apply_csp = not path.startswith(_DOCS_PREFIXES)

        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                present = {k.lower() for k, _ in headers}
                for name, value in SECURITY_HEADERS:
                    if name not in present:
                        headers.append((name, value))
                if apply_csp and b"content-security-policy" not in present:
                    headers.append((b"content-security-policy", CONTENT_SECURITY_POLICY.encode("latin-1")))
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, send_with_headers)
