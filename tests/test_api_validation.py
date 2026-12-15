"""Request-option validation for /api/analyze (and shared /api/report).

Invalid options must return a safe, consistent HTTP 422 — never an unhandled
500 and never a misleading "instant" timing from a nonsensical rate. Synthetic
passwords only.
"""

import json

PW = "abc12345"


def _analyze(client, **extra):
    payload = {"password": PW}
    payload.update(extra)
    return client.post("/api/analyze", json=payload)


def _analyze_raw(client, body: str):
    return client.post("/api/analyze", data=body, content_type="application/json")


# --- policy_preset -------------------------------------------------------
def test_preset_wrong_type_rejected(client):
    r = _analyze(client, policy_preset=123)
    assert r.status_code == 422
    assert r.get_json()["error"] == "invalid_options"


def test_preset_unknown_name_rejected(client):
    r = _analyze(client, policy_preset="totally-bogus")
    assert r.status_code == 422
    assert r.get_json()["error"] == "invalid_options"


# --- policy_custom -------------------------------------------------------
def test_custom_min_length_non_integer_rejected(client):
    # Previously raised an unhandled ValueError (HTTP 500).
    r = _analyze(client, policy_preset="custom", policy_custom={"min_length": "abc"})
    assert r.status_code == 422
    assert r.get_json()["error"] == "invalid_options"


def test_custom_min_length_bool_rejected(client):
    r = _analyze(client, policy_preset="custom", policy_custom={"min_length": True})
    assert r.status_code == 422


def test_custom_min_greater_than_max_rejected(client):
    r = _analyze(client, policy_preset="custom",
                 policy_custom={"min_length": 50, "max_length": 10})
    assert r.status_code == 422


def test_custom_negative_length_rejected(client):
    r = _analyze(client, policy_preset="custom", policy_custom={"min_length": -5})
    assert r.status_code == 422


def test_custom_bool_field_wrong_type_rejected(client):
    r = _analyze(client, policy_preset="custom", policy_custom={"require_upper": "yes"})
    assert r.status_code == 422


def test_custom_unknown_key_rejected(client):
    r = _analyze(client, policy_preset="custom", policy_custom={"min_lengthX": 10})
    assert r.status_code == 422


def test_custom_valid_options_ok(client):
    r = _analyze(client, policy_preset="custom",
                 policy_custom={"min_length": 8, "require_digit": True, "reject_common": False})
    assert r.status_code == 200
    d = r.get_json()["data"]
    keys = {c["key"] for c in d["policy"]["checks"]}
    assert "require_digit" in keys


# --- attack_rates --------------------------------------------------------
def test_attack_rate_infinity_string_rejected(client):
    r = _analyze(client, attack_rates={"offline_fast_hash": "Infinity"})
    assert r.status_code == 422
    assert r.get_json()["error"] == "invalid_options"


def test_attack_rate_json_infinity_rejected(client):
    # Raw JSON literal Infinity (was previously accepted -> "instant").
    body = '{"password": "%s", "attack_rates": {"offline_fast_hash": Infinity}}' % PW
    r = _analyze_raw(client, body)
    assert r.status_code == 422


def test_attack_rate_nan_rejected(client):
    body = '{"password": "%s", "attack_rates": {"offline_fast_hash": NaN}}' % PW
    r = _analyze_raw(client, body)
    assert r.status_code == 422


def test_attack_rate_zero_rejected(client):
    r = _analyze(client, attack_rates={"offline_fast_hash": 0})
    assert r.status_code == 422


def test_attack_rate_negative_rejected(client):
    r = _analyze(client, attack_rates={"offline_fast_hash": -10})
    assert r.status_code == 422


def test_attack_rate_absurdly_large_rejected(client):
    r = _analyze(client, attack_rates={"offline_fast_hash": 1e30})
    assert r.status_code == 422


def test_attack_rate_unknown_scenario_rejected(client):
    r = _analyze(client, attack_rates={"made_up_scenario": 1000})
    assert r.status_code == 422


def test_attack_rate_valid_override_ok_and_flagged(client):
    r = _analyze(client, attack_rates={"offline_fast_hash": 5e10})
    assert r.status_code == 200
    d = r.get_json()["data"]
    fast = next(s for s in d["attack_scenarios"] if s["key"] == "offline_fast_hash")
    assert fast["rate_source"] == "user_configured"
    assert fast["guesses_per_second"] == 5e10
    # The explanation must NOT keep asserting the illustrative default rate.
    assert "1e11" not in fast["explanation_en"]
    assert "user" in fast["explanation_en"].lower()


def test_attack_rate_huge_integer_rejected(client):
    # 10**400 overflows float(); must be a safe 422, not an OverflowError.
    r = _analyze(client, attack_rates={"offline_fast_hash": 10 ** 400})
    assert r.status_code == 422
    assert r.get_json()["error"] == "invalid_options"


def test_attack_rate_huge_negative_integer_rejected(client):
    r = _analyze(client, attack_rates={"offline_fast_hash": -(10 ** 400)})
    assert r.status_code == 422


# --- effective (merged) policy conflicts (finding 2) --------------------
def test_custom_max_below_inherited_min_rejected(client):
    # Inherited min_length is 12; max_length=5 makes the effective policy
    # unsatisfiable even though only max_length was supplied.
    r = _analyze(client, policy_preset="custom", policy_custom={"max_length": 5})
    assert r.status_code == 422
    assert r.get_json()["error"] == "invalid_options"


def test_custom_min_above_inherited_max_rejected(client):
    # Inherited max_length is 1024; min_length=2000 (within the 1..4096 bound)
    # conflicts with it.
    r = _analyze(client, policy_preset="custom", policy_custom={"min_length": 2000})
    assert r.status_code == 422


def test_custom_both_supplied_min_gt_max_rejected(client):
    r = _analyze(client, policy_preset="custom",
                 policy_custom={"min_length": 20, "max_length": 10})
    assert r.status_code == 422


def test_custom_equal_min_max_ok(client):
    r = _analyze(client, policy_preset="custom",
                 policy_custom={"min_length": 10, "max_length": 10})
    assert r.status_code == 200


def test_custom_partial_override_ok(client):
    # Lowering only min_length below the inherited max is satisfiable.
    r = _analyze(client, policy_preset="custom", policy_custom={"min_length": 8})
    assert r.status_code == 200


def test_custom_complete_valid_ok(client):
    r = _analyze(client, policy_preset="custom",
                 policy_custom={"min_length": 8, "max_length": 64,
                                "require_digit": True, "reject_common": True})
    assert r.status_code == 200


def test_effective_policy_conflict_via_report_password_path(client):
    # The same effective-policy validation applies to password-based /api/report.
    r = client.post("/api/report", json={
        "password": "synthetic-review",
        "policy_preset": "custom",
        "policy_custom": {"max_length": 5},
    })
    assert r.status_code == 422
    assert r.get_json()["error"] == "invalid_options"


def test_valid_policy_report_password_path_ok(client):
    r = client.post("/api/report", json={
        "password": "River9Mountain!Glass",
        "policy_preset": "custom",
        "policy_custom": {"min_length": 8, "max_length": 64},
    })
    assert r.status_code == 200
    assert "report_meta" in r.get_json()["data"]


def test_valid_policy_change_does_not_affect_strength(client):
    a = client.post("/api/analyze", json={
        "password": "Abcdef1!", "policy_preset": "length_focused"}).get_json()["data"]
    b = client.post("/api/analyze", json={
        "password": "Abcdef1!", "policy_preset": "custom",
        "policy_custom": {"min_length": 8, "max_length": 64}}).get_json()["data"]
    assert a["strength"]["guesses_log10"] == b["strength"]["guesses_log10"]


def test_invalid_options_never_500(client):
    bad_cases = [
        {"policy_preset": 5},
        {"policy_preset": "nope"},
        {"policy_preset": "custom", "policy_custom": {"min_length": "x"}},
        {"policy_preset": "custom", "policy_custom": {"max_length": 5}},
        {"attack_rates": {"offline_fast_hash": -1}},
        {"attack_rates": {"offline_fast_hash": 10 ** 400}},
        {"attack_rates": {"unknown": 1}},
    ]
    for extra in bad_cases:
        r = _analyze(client, **extra)
        assert r.status_code == 422, extra
        assert r.status_code != 500
