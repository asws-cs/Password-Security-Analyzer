"""Policy evaluation tests — compliance is independent of strength."""

from app.services import policy_checker as pc


def test_min_length_enforced():
    r = pc.evaluate_policy("short", preset="length_focused")
    min_check = next(c for c in r.checks if c.key == "min_length")
    assert min_check.passed is False
    assert r.compliant is False


def test_length_focused_allows_passphrase_without_all_classes():
    # all-lowercase long passphrase: strong idea, no composition required
    r = pc.evaluate_policy("river mountain glass copper lantern", preset="length_focused")
    assert r.compliant is True
    # it must NOT require composition classes
    keys = {c.key for c in r.checks}
    assert "require_upper" not in keys


def test_legacy_composition_requires_all_classes():
    r = pc.evaluate_policy("alllowercaseonly", preset="legacy_composition")
    assert r.compliant is False
    # a value with all classes passes composition
    r2 = pc.evaluate_policy("Abcdef1!", preset="legacy_composition")
    comp_keys = {c.key for c in r2.checks if c.key.startswith("require_")}
    assert {"require_upper", "require_lower", "require_digit", "require_symbol"} <= comp_keys


def test_whitespace_restriction_legacy():
    r = pc.evaluate_policy("Abc def1!", preset="legacy_composition")
    nw = next(c for c in r.checks if c.key == "no_whitespace")
    assert nw.passed is False


def test_whitespace_allowed_length_focused():
    r = pc.evaluate_policy("a long spaced phrase here", preset="length_focused")
    keys = {c.key for c in r.checks}
    # length_focused allows whitespace -> no no_whitespace check present
    assert "no_whitespace" not in keys


def test_common_rejected():
    r = pc.evaluate_policy("password", preset="length_focused")
    nc = next(c for c in r.checks if c.key == "not_common")
    assert nc.passed is False


def test_custom_policy():
    r = pc.evaluate_policy(
        "abcdefgh",
        preset="custom",
        custom={"min_length": 8, "require_digit": True, "reject_common": False},
    )
    # length passes, digit fails
    assert next(c for c in r.checks if c.key == "min_length").passed is True
    assert next(c for c in r.checks if c.key == "require_digit").passed is False


def test_policy_independent_of_strength_in_analysis(client):
    # Changing the preset must not change the guessability estimate.
    a = client.post("/api/analyze", json={"password": "Abcdef1!", "policy_preset": "length_focused"}).get_json()["data"]
    b = client.post("/api/analyze", json={"password": "Abcdef1!", "policy_preset": "legacy_composition"}).get_json()["data"]
    assert a["strength"]["guesses_log10"] == b["strength"]["guesses_log10"]
    assert a["entropy"]["guesswork_bits"] == b["entropy"]["guesswork_bits"]
    # but the policy verdicts can differ
    assert a["policy"]["preset"] != b["policy"]["preset"]


def test_empty_password_not_compliant():
    r = pc.evaluate_policy("", preset="length_focused")
    assert r.compliant is False
