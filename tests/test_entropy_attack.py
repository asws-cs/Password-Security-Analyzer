"""Entropy, guesswork, and attack-time estimator unit tests."""

import math

from app.services import entropy as ent
from app.services import attack_estimator as ae


def test_generation_entropy_known_example():
    # 10 chars from a 62-symbol alphabet -> 10 * log2(62)
    expected = 10 * math.log2(62)
    assert abs(ent.generation_entropy(10, 62) - round(expected, 2)) < 0.01


def test_theoretical_is_upper_bound_flagged():
    t = ent.theoretical_entropy("abcABC123")
    assert t.is_upper_bound is True
    assert t.pool_size == 26 + 26 + 10
    assert t.bits > 0


def test_theoretical_empty():
    t = ent.theoretical_entropy("")
    assert t.bits == 0.0


def test_guesswork_bits_edges():
    assert ent.guesswork_bits(0) == 0.0
    assert ent.guesswork_bits(1) == 0.0
    assert ent.guesswork_bits(-5) == 0.0
    assert abs(ent.guesswork_bits(1024) - 10.0) < 0.01


def test_guesswork_bits_large_no_overflow():
    # Very large guess counts must not overflow.
    val = ent.guesswork_bits(1e300)
    assert math.isfinite(val)
    assert val > 900  # log2(1e300) ~ 996


def test_bits_from_log10():
    # log10 = 3 -> 1000 guesses -> log2(1000) ~ 9.97
    assert abs(ent.bits_from_log10(3) - 9.97) < 0.05


def test_humanize_bounds():
    assert ae.humanize_seconds(0) == "instant"
    assert ae.humanize_seconds(0.4) == "less than a second"
    assert "years" in ae.humanize_seconds(ae.SECONDS_PER_YEAR * 5)
    # Enormous durations are banded, not printed as raw huge numbers.
    big = ae.humanize_seconds(ae.SECONDS_PER_YEAR * 1e15)
    assert "trillions" in big


def test_scenarios_present_and_labeled():
    est = ae.estimate_times(1e12)
    keys = {s.key for s in est}
    assert keys == {"online_throttled", "online_unthrottled", "offline_slow_hash", "offline_fast_hash"}
    for s in est:
        assert s.rate_source == "illustrative_default"
        assert s.guesses_per_second > 0


def test_custom_rate_flagged_user_configured():
    est = ae.estimate_times(1e12, {"offline_fast_hash": 5e10})
    fast = next(s for s in est if s.key == "offline_fast_hash")
    assert fast.rate_source == "user_configured"
    assert fast.guesses_per_second == 5e10


def test_faster_rate_means_less_time():
    est = ae.estimate_times(1e12)
    slow = next(s for s in est if s.key == "offline_slow_hash").seconds
    fast = next(s for s in est if s.key == "offline_fast_hash").seconds
    assert fast < slow


def test_brute_force_not_halved_indiscriminately():
    b = ae.brute_force_space(72, 10)
    # full space and expected (half) are reported SEPARATELY
    assert b["full_space_log10"] > b["expected_guesses_log10"]
    diff = b["full_space_log10"] - b["expected_guesses_log10"]
    # difference equals log10(2) ~ 0.301
    assert abs(diff - math.log10(2)) < 0.01


def test_brute_force_insufficient_input():
    b = ae.brute_force_space(1, 0)
    assert b["full_space_log10"] == 0.0
