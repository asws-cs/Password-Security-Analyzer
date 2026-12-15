"""Flask application factory for the Password Security Analyzer.

Wires configuration, blueprints, security headers, a strict Content Security
Policy, a double-submit CSRF guard for JSON endpoints, simple in-process rate
limiting, and safe, consistent error handlers.
"""

from __future__ import annotations

import secrets
import time
from collections import defaultdict, deque
from urllib.parse import urlsplit

from flask import Flask, g, jsonify, request

from .config import resolve_config
from .services.breach_checker import build_checker_from_config

CSRF_COOKIE = "csrf_token"
CSRF_HEADER = "X-CSRF-Token"


# ---------------------------------------------------------------------------
# Simple in-process sliding-window rate limiter (per client IP).
# ---------------------------------------------------------------------------
class _RateLimiter:
    def __init__(self, max_requests: int, window_seconds: int) -> None:
        self.max = max_requests
        self.window = window_seconds
        self._hits: dict[str, deque] = defaultdict(deque)

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        dq = self._hits[key]
        while dq and now - dq[0] > self.window:
            dq.popleft()
        if len(dq) >= self.max:
            return False
        dq.append(now)
        return True


def _client_key() -> str:
    # Dev server binds to localhost; remote_addr is sufficient. Behind a proxy
    # in production, configure ProxyFix (documented in README) so this is real.
    return request.remote_addr or "unknown"


def create_app(config_name: str | None = None) -> Flask:
    app = Flask(__name__)
    config_cls = resolve_config(config_name)
    app.config.from_object(config_cls)

    # Shared breach checker (holds the bounded range cache).
    app.extensions = getattr(app, "extensions", {})
    app.extensions["breach_checker"] = build_checker_from_config(app.config)

    limiter = _RateLimiter(
        app.config.get("RATE_LIMIT_MAX_REQUESTS", 60),
        app.config.get("RATE_LIMIT_WINDOW_SECONDS", 60),
    )
    app.extensions["rate_limiter"] = limiter

    # -- request guards ----------------------------------------------------
    @app.before_request
    def _guard():  # noqa: C901 - small, linear guard
        # Config is read per-request so tests/tooling can toggle it after the
        # app is created.
        csrf_enabled = app.config.get(
            "CSRF_ENABLED", not app.config.get("TESTING", False)
        )
        # Rate limit only the API surface. Read limits dynamically.
        if request.path.startswith("/api/") and app.config.get("RATE_LIMIT_ENABLED", True):
            limiter.max = app.config.get("RATE_LIMIT_MAX_REQUESTS", 60)
            limiter.window = app.config.get("RATE_LIMIT_WINDOW_SECONDS", 60)
            if not limiter.allow(_client_key()):
                resp = jsonify(
                    {
                        "ok": False,
                        "error": "rate_limited",
                        "message": "Too many requests. Please slow down.",
                    }
                )
                resp.status_code = 429
                return resp

        if request.method == "POST" and request.path.startswith("/api/"):
            # Strict JSON content-type.
            ctype = (request.content_type or "").split(";")[0].strip().lower()
            if ctype != "application/json":
                return _error("unsupported_media_type", "Expected application/json.", 415)

            # Same-origin enforcement via Origin/Referer (when present). Compare
            # PARSED origins (scheme, host, port) — never a string prefix, which
            # would accept e.g. "http://localhost:5000.evil.com".
            origin = request.headers.get("Origin") or request.headers.get("Referer")
            if origin:
                o = urlsplit(origin)
                r = urlsplit(request.host_url)
                # Compare scheme + netloc (host:port). netloc is compared as a
                # whole, so a host that merely shares a textual prefix with ours
                # (e.g. "localhost.evil.com" or "localhost:80.evil.com") does not
                # match, and a non-numeric port cannot raise during parsing.
                if (o.scheme, o.netloc.lower()) != (r.scheme, r.netloc.lower()):
                    return _error("forbidden_origin", "Cross-origin request blocked.", 403)

            # Double-submit CSRF: header must match the cookie (constant-time).
            if csrf_enabled:
                cookie_tok = request.cookies.get(CSRF_COOKIE, "")
                header_tok = request.headers.get(CSRF_HEADER, "")
                if not cookie_tok or not header_tok or not secrets.compare_digest(
                    cookie_tok, header_tok
                ):
                    return _error("csrf_failed", "Missing or invalid CSRF token.", 403)

    @app.after_request
    def _secure_headers(resp):
        # Content Security Policy compatible with locally-served assets only.
        resp.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; "
            "font-src 'self'; "
            "connect-src 'self'; "
            "base-uri 'none'; "
            "form-action 'self'; "
            "frame-ancestors 'none'; "
            "object-src 'none'",
        )
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("Referrer-Policy", "no-referrer")
        resp.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        resp.headers.setdefault(
            "Permissions-Policy",
            "geolocation=(), microphone=(), camera=(), payment=()",
        )
        # Never cache sensitive responses (analysis / breach / generate / page).
        if request.path.startswith("/api/") or request.path in ("/", "/methodology"):
            resp.headers["Cache-Control"] = "no-store"
            resp.headers["Pragma"] = "no-cache"

        # Issue the CSRF cookie for page loads, but only when it would CHANGE the
        # browser's current value. web._csrf_token reuses a valid existing cookie,
        # so ordinary navigation (e.g. opening /methodology) does not rotate the
        # token and invalidate a page already open in another tab.
        if request.path in ("/", "/methodology") and request.method == "GET":
            token = getattr(g, "csrf_token", None) or secrets.token_urlsafe(32)
            if request.cookies.get(CSRF_COOKIE) != token:
                resp.set_cookie(
                    CSRF_COOKIE,
                    token,
                    samesite="Strict",
                    secure=request.is_secure,
                    # JS reads the token from the <meta> tag (same per-request
                    # value), so the cookie need not be script-readable.
                    httponly=True,
                    max_age=3600,
                )
        return resp

    # -- blueprints --------------------------------------------------------
    from .routes.web import web_bp
    from .routes.api import api_bp

    app.register_blueprint(web_bp)
    app.register_blueprint(api_bp)

    # -- error handlers (safe, consistent JSON for API; HTML otherwise) ----
    def _wants_json() -> bool:
        return request.path.startswith("/api/") or request.accept_mimetypes.best == "application/json"

    @app.errorhandler(400)
    def _bad_request(e):
        if _wants_json():
            return _error("bad_request", "Malformed request.", 400)
        return ("Bad request", 400)

    @app.errorhandler(404)
    def _not_found(e):
        if _wants_json():
            return _error("not_found", "Resource not found.", 404)
        return ("Not found", 404)

    @app.errorhandler(413)
    def _too_large(e):
        if _wants_json():
            return _error("payload_too_large", "Request body too large.", 413)
        return ("Payload too large", 413)

    @app.errorhandler(415)
    def _unsupported(e):
        return _error("unsupported_media_type", "Expected application/json.", 415)

    @app.errorhandler(500)
    def _server_error(e):  # pragma: no cover - defensive
        if _wants_json():
            return _error("server_error", "An internal error occurred.", 500)
        return ("Internal server error", 500)

    return app


def _error(code: str, message: str, status: int):
    resp = jsonify({"ok": False, "error": code, "message": message})
    resp.status_code = status
    resp.headers["Cache-Control"] = "no-store"
    return resp
