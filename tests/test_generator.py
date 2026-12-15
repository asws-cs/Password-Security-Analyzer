"""Generator tests — secure randomness, constraints, and honest entropy."""

import string

import pytest

from app.services import generator as g
from app.services.generator import GeneratorError


def test_requested_length():
    p = g.generate_password(length=24)
    assert p.length == 24
    assert len(p.value) == 24


def test_alphabet_respected_digits_only():
    p = g.generate_password(
        length=12, use_lower=False, use_upper=False, use_digits=True,
        use_symbols=False, require_each_selected_class=False,
    )
    assert all(ch in string.digits for ch in p.value)
    assert p.alphabet_size == 10


def test_required_classes_present():
    for _ in range(25):  # repeat: rejection sampling must always satisfy this
        p = g.generate_password(
            length=12, use_lower=True, use_upper=True, use_digits=True,
            use_symbols=True, require_each_selected_class=True,
        )
        assert any(c.islower() for c in p.value)
        assert any(c.isupper() for c in p.value)
        assert any(c.isdigit() for c in p.value)
        assert any(c in g.SYMBOLS for c in p.value)


def test_no_charset_selected_raises():
    with pytest.raises(GeneratorError):
        g.generate_password(
            length=10, use_lower=False, use_upper=False,
            use_digits=False, use_symbols=False,
        )


def test_length_too_short_for_classes():
    with pytest.raises(GeneratorError):
        g.generate_password(length=3, require_each_selected_class=True)


def test_length_bounds():
    with pytest.raises(GeneratorError):
        g.generate_password(length=2)
    with pytest.raises(GeneratorError):
        g.generate_password(length=9999)


def test_exclude_ambiguous():
    p = g.generate_password(length=40, exclude_ambiguous=True, require_each_selected_class=False)
    assert not (set(p.value) & g.AMBIGUOUS)


def test_entropy_constrained_below_unconstrained():
    constrained = g.generate_password(length=12, require_each_selected_class=True)
    unconstrained = g.generate_password(length=12, require_each_selected_class=False)
    # same alphabet size -> constrained entropy is <= unconstrained
    assert constrained.alphabet_size == unconstrained.alphabet_size
    assert constrained.entropy_bits <= unconstrained.entropy_bits + 0.01


def test_count_valid_strings_matches_bruteforce_small():
    # Brute-check inclusion-exclusion on a tiny case: length 2, two classes of
    # sizes 1 and 1 over a 2-symbol alphabet -> only "ab","ba" valid = 2.
    assert g._count_valid_strings(2, [1, 1], 2) == 2


def test_passphrase_word_count_and_entropy():
    words = g.load_passphrase_words()
    assert len(words) > 100
    pp = g.generate_passphrase(words, word_count=6)
    assert pp.word_count == 6
    assert pp.value.count("-") == 5
    assert pp.eligible_words == len(words)
    assert pp.is_demo_list is True
    # entropy = words * log2(N)
    import math
    assert abs(pp.entropy_bits - round(6 * math.log2(len(words)), 2)) < 0.01


def test_passphrase_invalid_word_count():
    words = g.load_passphrase_words()
    with pytest.raises(GeneratorError):
        g.generate_passphrase(words, word_count=1)
    with pytest.raises(GeneratorError):
        g.generate_passphrase(words, word_count=100)


def test_passphrase_separator_and_capitalize():
    words = g.load_passphrase_words()
    pp = g.generate_passphrase(words, word_count=4, separator=".", capitalize=True)
    parts = pp.value.split(".")
    assert len(parts) == 4
    assert all(w[0].isupper() for w in parts)


def test_api_generate_password_invalid_options(client):
    r = client.post("/api/generate/password", json={
        "length": 10, "use_lower": False, "use_upper": False,
        "use_digits": False, "use_symbols": False,
    })
    assert r.status_code == 422
    assert r.get_json()["error"] == "invalid_options"
