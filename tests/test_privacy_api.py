"""Privacy and API-contract tests.

Verify that passwords, matched fragments, raw estimator output, and hashes never
leak; that reports exclude sensitive fields; that invalid/oversized/ malformed
requests are handled safely; and that sensitive responses use no-store caching.
"""

import json

from app.services import analyzer, report_builder


SENTINEL = "Zebra$Marker7726xQ"  # distinctive synthetic password


def test_password_not_echoed_in_analysis(client):
    r = client.post("/api/analyze", json={"password": SENTINEL})
    raw = r.get_data(as_text=True)
    assert SENTINEL not in raw
    # also no obvious fragment
    assert "Zebra" not in raw
    assert "Marker" not in raw


def test_no_raw_zxcvbn_sequence_or_tokens(client):
    r = client.post("/api/analyze", json={"password": "Summer2026!"})
    data = r.get_json()["data"]
    blob = json.dumps(data)
    # zxcvbn leaks via these keys; none should be present as JSON keys.
    # (We match the quoted key form so the legitimate "password_length" field
    # does not cause a false positive.)
    for forbidden in ('"token"', '"matched_word"', '"base_token"', '"sequence"', '"password"'):
        assert forbidden not in blob
    # patterns expose only safe fields
    for p in data["patterns"]:
        assert set(p.keys()) <= {
            "category", "title_en", "title_ar", "detail_en", "detail_ar",
            "span_length", "source",
        }


def test_report_excludes_sensitive_fields():
    result = analyzer.analyze(SENTINEL)
    report = report_builder.build_report(result)
    blob = json.dumps(report)
    assert SENTINEL not in blob
    assert '"token"' not in blob
    assert '"matched_word"' not in blob
    assert '"password"' not in blob  # quoted key; "password_length" is allowed
    # report has metadata and strength, but never a 'value' secret field
    assert "report_meta" in report
    assert '"value"' not in blob


def test_invalid_json_handled(client):
    r = client.post("/api/analyze", data="not json", content_type="application/json")
    assert r.status_code == 400
    assert r.get_json()["error"] == "invalid_json"


def test_wrong_content_type_rejected(client):
    r = client.post("/api/analyze", data="password=x", content_type="application/x-www-form-urlencoded")
    assert r.status_code == 415


def test_oversized_request_rejected(client, app):
    # Exceed MAX_CONTENT_LENGTH with a huge body.
    big = "a" * (app.config["MAX_CONTENT_LENGTH"] + 1000)
    r = client.post("/api/analyze", data=json.dumps({"password": big}),
                    content_type="application/json")
    # Oversized bodies are rejected: 413 (hard limit) or 400 (parse refused the
    # over-limit body). Either is a safe rejection; the point is it is NOT 200.
    assert r.status_code in (400, 413, 422)
    assert r.status_code != 200


def test_no_store_on_sensitive_responses(client):
    r = client.post("/api/analyze", json={"password": "abc12345"})
    assert r.headers.get("Cache-Control") == "no-store"


def test_security_headers_present(client):
    r = client.get("/")
    assert "Content-Security-Policy" in r.headers
    assert r.headers.get("X-Content-Type-Options") == "nosniff"
    assert r.headers.get("X-Frame-Options") == "DENY"
    assert r.headers.get("Referrer-Policy") == "no-referrer"


def test_index_sets_csrf_cookie(client):
    r = client.get("/")
    set_cookie = r.headers.get("Set-Cookie", "")
    assert "csrf_token=" in set_cookie
    assert "SameSite=Strict" in set_cookie


def test_password_never_in_url_query(client):
    # GET analyze must not exist (POST-only); a GET should be 405.
    r = client.get("/api/analyze?password=leak")
    assert r.status_code in (404, 405)


def test_consistent_error_envelope(client):
    r = client.post("/api/analyze", json={"password": ""})
    body = r.get_json()
    assert set(body.keys()) == {"ok", "error", "message"}
    assert body["ok"] is False


def test_report_endpoint_from_analysis(client):
    a = client.post("/api/analyze", json={"password": "River9Mountain!Glass"}).get_json()["data"]
    r = client.post("/api/report", json={"analysis": a})
    assert r.status_code == 200
    rep = r.get_json()["data"]
    assert "report_meta" in rep
    assert rep["report_meta"]["application"].startswith("Password Security")
