"""Analysis endpoint and service behaviour. Synthetic passwords only."""

import pytest

from app.services import analyzer
from app.services.analyzer import AnalysisError


def _analyze(client, password, **extra):
    payload = {"password": password}
    payload.update(extra)
    return client.post("/api/analyze", json=payload)


def test_empty_password_rejected(client):
    r = _analyze(client, "")
    assert r.status_code == 422
    assert r.get_json()["error"] == "empty_password"


def test_common_password_is_weak(client):
    r = _analyze(client, "password")
    assert r.status_code == 200
    d = r.get_json()["data"]
    assert d["strength"]["score"] <= 1
    cats = {p["category"] for p in d["patterns"]}
    assert "common_password" in cats or "dictionary" in cats


def test_repeated_characters_detected(client):
    r = _analyze(client, "aaaaaaaa")
    d = r.get_json()["data"]
    cats = {p["category"] for p in d["patterns"]}
    assert "repeat" in cats
    assert d["strength"]["score"] <= 1


def test_repeated_substring_detected(client):
    r = _analyze(client, "abcabcabc")
    d = r.get_json()["data"]
    cats = {p["category"] for p in d["patterns"]}
    assert "repeated_block" in cats or "sequence" in cats


def test_keyboard_pattern_detected(client):
    r = _analyze(client, "qwertyuiop")
    d = r.get_json()["data"]
    cats = {p["category"] for p in d["patterns"]}
    assert "spatial" in cats


def test_word_plus_year_pattern(client):
    r = _analyze(client, "Summer2026!")
    d = r.get_json()["data"]
    cats = {p["category"] for p in d["patterns"]}
    # zxcvbn should flag the dictionary word and/or the year.
    assert cats & {"dictionary", "date", "regex"}


def test_long_passphrase_is_strong(client):
    r = _analyze(client, "correct horse battery staple river mountain glass")
    d = r.get_json()["data"]
    assert d["strength"]["score"] >= 3


def test_random_value_not_asserted_exactly(client):
    # Avoid brittle exact-score assertions for random-looking strings; just
    # require it to be clearly better than a trivial password.
    r = _analyze(client, "G7#qLp2!vR9z")
    d = r.get_json()["data"]
    assert d["strength"]["score"] >= 2


def test_arabic_text_analyzed(client):
    r = _analyze(client, "كلمةالمرورالسرية")
    assert r.status_code == 200
    d = r.get_json()["data"]
    assert d["password_length"] == len("كلمةالمرورالسرية")


def test_unicode_and_emoji(client):
    r = _analyze(client, "café☕mañana😀2026")
    assert r.status_code == 200
    d = r.get_json()["data"]
    assert d["password_length"] >= 10


def test_whitespace_not_trimmed(client):
    pw = "  spaced out phrase  "
    r = _analyze(client, pw)
    d = r.get_json()["data"]
    # length must reflect the leading/trailing whitespace (no silent trim)
    assert d["password_length"] == len(pw)


def test_max_length_boundary(client, app):
    limit = app.config["MAX_PASSWORD_CODEPOINTS"]
    ok = _analyze(client, "a" * limit)
    assert ok.status_code == 200
    too_long = _analyze(client, "a" * (limit + 1))
    assert too_long.status_code == 422
    assert too_long.get_json()["error"] == "password_too_long"


def test_invalid_type_rejected(client):
    r = client.post("/api/analyze", json={"password": 12345})
    assert r.status_code == 422
    assert r.get_json()["error"] == "invalid_type"


def test_service_raises_on_empty():
    with pytest.raises(AnalysisError):
        analyzer.analyze("")


def test_diversity_alone_not_strong(client):
    # Contains all classes but is a predictable word+year+symbol.
    weak = _analyze(client, "Password1!").get_json()["data"]
    # A long random-ish value of similar classes should score higher.
    strong = _analyze(client, "7xK#mQ2vL9pA").get_json()["data"]
    assert strong["strength"]["score"] >= weak["strength"]["score"]
    # predictable one should not be rated very strong
    assert weak["strength"]["score"] <= 2


def test_display_score_consistent_with_label(client):
    d = _analyze(client, "password").get_json()["data"]
    s = d["strength"]
    # banded mapping: score 0 -> 0..20 display
    assert 0 <= s["display_score_100"] <= 20


# ---------------------------------------------------------------------------
# Finding 6: long input beyond the benchmarked estimator limit.
# ---------------------------------------------------------------------------
def test_estimator_limit_boundary_available(client):
    limit = analyzer.ANALYSIS_MAX_LEN
    at = _analyze(client, "a" * limit).get_json()["data"]
    assert at["strength"]["available"] is True
    assert at["strength"]["score"] is not None
    assert at["estimator"] == "zxcvbn"
    # the full input was analyzed
    assert at["strength"]["analyzed_length"] == limit


def test_over_limit_guessability_unavailable(client):
    limit = analyzer.ANALYSIS_MAX_LEN
    d = _analyze(client, "a" * (limit + 1)).get_json()["data"]
    assert d["strength"]["available"] is False
    assert d["strength"]["score"] is None
    assert d["strength"]["guesses_log10"] is None
    assert d["strength"]["availability_reason"] == "input_too_long"
    assert d["estimator"] == "unavailable"
    assert d["guessability_available"] is False
    # attack timing is NOT shown for the complete password (no prefix timing).
    assert d["attack_available"] is False
    assert d["attack_scenarios"] == []
    assert d["attack_unavailable_note_ar"]
    # full-input pattern detection still works (repeat is detected).
    cats = {p["category"] for p in d["patterns"]}
    assert "repeat" in cats
    # length still reflects the entire input.
    assert d["password_length"] == limit + 1


def test_over_limit_long_passphrase_and_unicode(client):
    limit = analyzer.ANALYSIS_MAX_LEN
    long_phrase = ("correct horse battery staple " * 10).strip()
    assert len(long_phrase) > limit
    d = _analyze(client, long_phrase).get_json()["data"]
    assert d["strength"]["available"] is False
    # Unicode well over the limit must not error either.
    unicode_long = "ك" * (limit + 5)
    du = _analyze(client, unicode_long).get_json()["data"]
    assert du["strength"]["available"] is False
    assert du["password_length"] == limit + 5


def test_over_limit_same_prefix_different_suffix_both_unavailable(client):
    limit = analyzer.ANALYSIS_MAX_LEN
    base = "a" * limit
    d1 = _analyze(client, base + "X" * 5).get_json()["data"]
    d2 = _analyze(client, base + "Y" * 9).get_json()["data"]
    # Neither is estimated on the shared prefix; both report unavailable.
    assert d1["strength"]["available"] is False
    assert d2["strength"]["available"] is False


# ---------------------------------------------------------------------------
# Finding 7: calibrated estimator unavailable (zxcvbn missing). No fabrication.
# ---------------------------------------------------------------------------
def _force_no_zxcvbn(monkeypatch):
    monkeypatch.setattr(analyzer, "_ZXCVBN_AVAILABLE", False)
    monkeypatch.setattr(analyzer, "_zxcvbn", None)


def test_missing_estimator_repeated_chars_not_fabricated(monkeypatch):
    _force_no_zxcvbn(monkeypatch)
    d = analyzer.analyze("a" * 200)
    s = d["strength"]
    assert s["available"] is False
    assert s["score"] is None            # NOT a fabricated 3/4
    assert s["guesses_log10"] is None    # NOT ~10^99
    assert d["estimator"] == "unavailable"
    assert d["entropy"]["guesswork_bits"] is None
    assert d["attack_available"] is False
    assert d["attack_scenarios"] == []
    # The repeated-character weakness is still detected locally.
    assert "repeat" in {p["category"] for p in d["patterns"]}
    assert s["availability_reason"] == "estimator_missing"
    # An explicit "estimator unavailable" suggestion is present.
    assert any(x["code"] == "estimator_unavailable" for x in d["suggestions"])


def test_missing_estimator_common_password_still_flagged(monkeypatch):
    _force_no_zxcvbn(monkeypatch)
    d = analyzer.analyze("password")
    assert d["strength"]["available"] is False
    cats = {p["category"] for p in d["patterns"]}
    assert "common_password" in cats or "sequence" in cats


def test_missing_estimator_sequence_still_flagged(monkeypatch):
    _force_no_zxcvbn(monkeypatch)
    d = analyzer.analyze("abcdefgh")
    assert d["strength"]["available"] is False
    assert "sequence" in {p["category"] for p in d["patterns"]}


def test_missing_estimator_random_like_not_fabricated(monkeypatch):
    _force_no_zxcvbn(monkeypatch)
    d = analyzer.analyze("G7#qLp2!vR9z")
    s = d["strength"]
    assert s["available"] is False
    assert s["score"] is None
    assert s["guesses_display"] == "—"
    # No misleading numerical timing when guessability is unavailable.
    assert d["attack_scenarios"] == []


def test_missing_estimator_policy_still_works(monkeypatch):
    _force_no_zxcvbn(monkeypatch)
    d = analyzer.analyze("Abcdef1!", policy_preset="legacy_composition")
    # Policy evaluation is independent of the estimator and must still run.
    assert "compliant" in d["policy"]
    assert d["policy"]["checks"]
