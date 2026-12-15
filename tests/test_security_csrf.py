"""CSRF double-submit guard and rate limiting (with protections enabled).

The 'testing' config disables CSRF/rate-limit for ergonomics, so these tests
build a 'development' app where both are ON.
"""

import re

import pytest

from app import create_app


@pytest.fixture()
def secure_client():
    app = create_app("development")
    app.config.update(RATE_LIMIT_ENABLED=False)  # isolate CSRF behaviour
    return app.test_client()


def _token_from_page(client, path="/") -> str:
    """Read the CSRF token the server rendered into the page's <meta> tag."""
    html = client.get(path).get_data(as_text=True)
    m = re.search(r'name="csrf-token"\s+content="([^"]+)"', html)
    return m.group(1) if m else ""


def test_post_without_csrf_blocked(secure_client):
    r = secure_client.post("/api/analyze", json={"password": "abc12345"})
    assert r.status_code == 403
    assert r.get_json()["error"] == "csrf_failed"


def test_post_with_matching_csrf_ok(secure_client):
    # Load the page to obtain a CSRF cookie, read the token from Set-Cookie.
    resp = secure_client.get("/")
    token = _token_from_set_cookie(resp.headers.get("Set-Cookie", ""))
    assert token
    # The test client already stores the cookie; supply the matching header.
    r = secure_client.post(
        "/api/analyze",
        json={"password": "abc12345"},
        headers={"X-CSRF-Token": token},
    )
    assert r.status_code == 200


def _token_from_set_cookie(set_cookie: str) -> str:
    # Set-Cookie looks like: "csrf_token=<value>; Path=/; SameSite=Strict; ..."
    for part in set_cookie.split(";"):
        part = part.strip()
        if part.startswith("csrf_token="):
            return part[len("csrf_token="):]
    return ""


def test_token_survives_opening_methodology(secure_client):
    # Analyzer token must remain usable after the user opens /methodology in the
    # same session (opening another page must not rotate the cookie/token).
    token = _token_from_page(secure_client, "/")
    assert token
    methodology_token = _token_from_page(secure_client, "/methodology")
    assert methodology_token == token
    r = secure_client.post(
        "/api/analyze",
        json={"password": "abc12345"},
        headers={"X-CSRF-Token": token},
    )
    assert r.status_code == 200


def test_multiple_page_loads_keep_same_token(secure_client):
    t1 = _token_from_page(secure_client, "/")
    t2 = _token_from_page(secure_client, "/")
    t3 = _token_from_page(secure_client, "/methodology")
    assert t1 and t1 == t2 == t3


def test_mismatched_token_rejected(secure_client):
    _token_from_page(secure_client, "/")  # establishes the cookie
    r = secure_client.post(
        "/api/analyze",
        json={"password": "abc12345"},
        headers={"X-CSRF-Token": "a-different-but-wellformed-token-value-123456"},
    )
    assert r.status_code == 403
    assert r.get_json()["error"] == "csrf_failed"


def test_foreign_origin_rejected(secure_client):
    token = _token_from_page(secure_client, "/")
    r = secure_client.post(
        "/api/analyze",
        json={"password": "abc12345"},
        headers={"X-CSRF-Token": token, "Origin": "http://evil.example.com"},
    )
    assert r.status_code == 403
    assert r.get_json()["error"] == "forbidden_origin"


def test_prefix_sharing_hostname_rejected(secure_client):
    # The request host is "localhost"; an attacker host that merely shares that
    # textual prefix must be rejected (parsed-origin comparison, not startswith).
    token = _token_from_page(secure_client, "/")
    for bad in ("http://localhost.evil.com", "http://localhost:80.evil.com"):
        r = secure_client.post(
            "/api/analyze",
            json={"password": "abc12345"},
            headers={"X-CSRF-Token": token, "Origin": bad},
        )
        assert r.status_code == 403, bad
        assert r.get_json()["error"] == "forbidden_origin"


def test_same_origin_allowed(secure_client):
    token = _token_from_page(secure_client, "/")
    r = secure_client.post(
        "/api/analyze",
        json={"password": "abc12345"},
        headers={"X-CSRF-Token": token, "Origin": "http://localhost"},
    )
    assert r.status_code == 200


def test_rate_limiting_triggers():
    app = create_app("development")
    app.config.update(
        CSRF_ENABLED=False,
        RATE_LIMIT_ENABLED=True,
        RATE_LIMIT_MAX_REQUESTS=3,
        RATE_LIMIT_WINDOW_SECONDS=60,
    )
    c = app.test_client()
    statuses = []
    for _ in range(5):
        statuses.append(c.post("/api/analyze", json={"password": "abc12345"}).status_code)
    assert 429 in statuses
