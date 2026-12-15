"""Server-rendered pages: the main analyzer UI and the methodology page."""

from __future__ import annotations

import re
import secrets

from flask import Blueprint, current_app, g, render_template, request

web_bp = Blueprint("web", __name__)

# Must match the cookie name used in app.__init__ (CSRF_COOKIE).
_CSRF_COOKIE = "csrf_token"
# A token we would have issued: URL-safe base64 of our 32-byte secret.
_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{32,128}$")


def _csrf_token() -> str:
    """Return the CSRF token for this request, REUSING a valid existing cookie.

    Reusing the browser's current token across ordinary page loads (and across
    tabs) means visiting another page — e.g. /methodology — does not rotate the
    cookie and invalidate a page already open. A fresh token is minted only when
    there is no usable cookie yet. after_request writes the cookie only when it
    differs from what the browser already holds.
    """
    token = getattr(g, "csrf_token", None)
    if token:
        return token
    existing = request.cookies.get(_CSRF_COOKIE, "")
    token = existing if _TOKEN_RE.match(existing) else secrets.token_urlsafe(32)
    g.csrf_token = token
    return token


@web_bp.route("/")
def index():
    return render_template(
        "index.html",
        csrf_token=_csrf_token(),
        app_name=current_app.config.get("APP_NAME"),
        app_version=current_app.config.get("APP_VERSION"),
        max_codepoints=current_app.config.get("MAX_PASSWORD_CODEPOINTS", 1024),
        hibp_enabled=current_app.config.get("HIBP_ENABLED", True),
    )


@web_bp.route("/methodology")
def methodology():
    return render_template(
        "methodology.html",
        csrf_token=_csrf_token(),
        app_name=current_app.config.get("APP_NAME"),
        app_version=current_app.config.get("APP_VERSION"),
    )
