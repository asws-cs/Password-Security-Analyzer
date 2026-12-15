"""Deep report sanitization: the report builder reconstructs field by field, so
injected nested fields and free text cannot pass through. Synthetic data only.
"""

import json

import pytest

from app.services import analyzer, report_builder
from app.services.report_builder import ReportError


SENTINEL_PW = "Sentinel$Leak9931Q"


def _report(client, analysis):
    return client.post("/api/report", json={"analysis": analysis})


def test_nested_password_and_hash_fields_cannot_pass(client):
    crafted = {
        "schema_version": "1.0",
        "guessability_available": True,
        "estimator": "zxcvbn",
        "password_length": 10,
        "strength": {"available": True, "score": 2, "password": "INJECTED_PW_SECRET"},
        "breach": {"status": "found", "count": 5, "hash": "INJECTED_HASH_SECRET"},
    }
    r = _report(client, crafted)
    assert r.status_code == 200
    rep = r.get_json()["data"]
    blob = json.dumps(rep)
    assert "INJECTED_PW_SECRET" not in blob
    assert "INJECTED_HASH_SECRET" not in blob
    # The reconstructed objects contain only known keys.
    assert "password" not in rep["strength"]
    assert "hash" not in rep["breach"]
    assert rep["breach"]["status"] == "found"
    assert rep["breach"]["count"] == 5


def test_unexpected_fields_in_nested_arrays_cannot_pass(client):
    crafted = {
        "schema_version": "1.0",
        "patterns": [
            {"category": "repeat", "span_length": 3, "secret": "ARRAY_INJECT_SECRET"},
            {"category": "totally-unknown", "evil": "DROP_ME"},
        ],
        "suggestions": [
            {"code": "length", "text_en": "OVERRIDDEN_TEXT_SECRET"},
            {"code": "not-a-real-code", "text_en": "DROP_ME_TOO"},
        ],
    }
    r = _report(client, crafted)
    assert r.status_code == 200
    rep = r.get_json()["data"]
    blob = json.dumps(rep)
    assert "ARRAY_INJECT_SECRET" not in blob
    assert "DROP_ME" not in blob
    assert "OVERRIDDEN_TEXT_SECRET" not in blob
    # The known pattern survives with only safe keys; the unknown one is dropped.
    assert len(rep["patterns"]) == 1
    assert set(rep["patterns"][0].keys()) == {
        "category", "title_en", "title_ar", "detail_en", "detail_ar",
        "span_length", "source",
    }
    # The valid suggestion survives with server text; the bad-code one is dropped.
    assert len(rep["suggestions"]) == 1
    assert rep["suggestions"][0]["code"] == "length"
    assert rep["suggestions"][0]["text_en"] != "OVERRIDDEN_TEXT_SECRET"


def test_incorrect_field_type_fails_safely(client):
    crafted = {"schema_version": "1.0", "password_length": "abc"}
    r = _report(client, crafted)
    assert r.status_code == 422
    assert r.get_json()["error"] == "invalid_options"


def test_incorrect_type_direct_builder_raises():
    with pytest.raises(ReportError):
        report_builder.build_report({"schema_version": "1.0", "password_length": []},
                                    trusted=False)


def test_legitimate_report_retains_supported_fields(client):
    analysis = client.post(
        "/api/analyze", json={"password": "River9Mountain!Glass"}
    ).get_json()["data"]
    r = _report(client, analysis)
    assert r.status_code == 200
    rep = r.get_json()["data"]
    for key in ("report_meta", "schema_version", "estimator", "password_length",
                "strength", "patterns", "entropy", "attack_scenarios",
                "attack_available", "policy", "suggestions", "breach"):
        assert key in rep, key
    assert rep["strength"]["score"] is not None
    assert rep["entropy"]["guesswork_bits"] is not None
    assert rep["report_meta"]["source"] == "client_submitted"


def test_synthetic_password_does_not_leak_through_flow(client):
    analysis = client.post(
        "/api/analyze", json={"password": SENTINEL_PW}
    ).get_json()["data"]
    r = _report(client, analysis)
    assert r.status_code == 200
    blob = json.dumps(r.get_json()["data"])
    assert SENTINEL_PW not in blob
    assert "Sentinel" not in blob


def test_nonstring_estimator_fails_safely(client):
    # A list where a string enum is expected must be a safe 422, not a TypeError.
    r = _report(client, {"schema_version": "1.0", "estimator": []})
    assert r.status_code == 422
    assert r.get_json()["error"] == "invalid_options"


def test_nonstring_schema_version_fails_safely(client):
    r = _report(client, {"schema_version": {}})
    assert r.status_code == 422


def test_nonstring_array_code_fields_dropped(client):
    crafted = {
        "schema_version": "1.0",
        "patterns": [{"category": []}, {"category": {}}],
        "suggestions": [{"code": []}],
        "attack_scenarios": [{"key": {}}],
        "policy": {"checks": [{"key": []}]},
    }
    r = _report(client, crafted)
    assert r.status_code == 200
    rep = r.get_json()["data"]
    assert rep["patterns"] == []
    assert rep["suggestions"] == []
    assert rep["attack_scenarios"] == []
    assert rep["policy"]["checks"] == []


def test_huge_integer_in_report_numeric_fails_safely(client):
    # 10**400 overflows float() during numeric validation -> safe 422.
    crafted = {"schema_version": "1.0",
               "strength": {"available": True, "score": 2, "guesses_log10": 10 ** 400}}
    r = _report(client, crafted)
    assert r.status_code == 422
    assert r.get_json()["error"] == "invalid_options"


def test_huge_integer_in_password_length_fails_safely(client):
    r = _report(client, {"schema_version": "1.0", "password_length": 10 ** 400})
    assert r.status_code == 422


def test_builder_nonstring_enum_raises_directly():
    with pytest.raises(ReportError):
        report_builder.build_report({"schema_version": "1.0", "estimator": ["x"]},
                                    trusted=False)


def test_valid_rates_and_reconstruction_still_work(client):
    # Sanity: a valid analysis with a valid custom rate still reconstructs fully.
    analysis = client.post("/api/analyze", json={
        "password": "River9Mountain!Glass",
        "attack_rates": {"offline_fast_hash": 5e10},
    }).get_json()["data"]
    r = _report(client, analysis)
    assert r.status_code == 200
    rep = r.get_json()["data"]
    assert rep["attack_scenarios"]
    assert rep["strength"]["score"] is not None


def test_trusted_builder_marks_server_source():
    result = analyzer.analyze(SENTINEL_PW)
    rep = report_builder.build_report(result, trusted=True)
    assert rep["report_meta"]["source"] == "server_analysis"
    blob = json.dumps(rep)
    assert SENTINEL_PW not in blob
    assert '"password"' not in blob
    assert '"value"' not in blob
