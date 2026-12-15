"""Synthetic evaluation dataset.

Every entry is a SYNTHETIC test input, not a password to use and not real personal
data. Inputs are FIXED (not randomly generated at runtime) so the evaluation
table is fully reproducible. The "random_like" entries are representative,
hand-authored random-looking strings used to illustrate how high-entropy inputs
score; they are not recommendations.

Kept intentionally separate from any user analysis report.
"""

from __future__ import annotations

# (case_id, category, value)
CASES: list[tuple[str, str, str]] = [
    # Common passwords
    ("C01", "common", "password"),
    ("C02", "common", "123456"),
    ("C03", "common", "qwerty"),
    ("C04", "common", "letmein"),
    ("C05", "common", "admin"),
    # Sequential strings
    ("S01", "sequential", "abcdefgh"),
    ("S02", "sequential", "12345678"),
    ("S03", "sequential", "abcdefghijklmnop"),
    ("S04", "sequential", "987654321"),
    # Repeated patterns
    ("R01", "repeated", "aaaaaaaa"),
    ("R02", "repeated", "abcabcabc"),
    ("R03", "repeated", "xyxyxyxyxy"),
    # Predictable substitutions (leet)
    ("L01", "substitution", "P@ssw0rd"),
    ("L02", "substitution", "l33th@x0r"),
    ("L03", "substitution", "Adm1n!"),
    # Word + year combinations
    ("W01", "word_year", "Summer2026!"),
    ("W02", "word_year", "Password2026!"),
    ("W03", "word_year", "Liverpool1998"),
    ("W04", "word_year", "Ahmed2024@"),
    # Long human-readable passphrases
    ("P01", "passphrase", "correct horse battery staple"),
    ("P02", "passphrase", "river mountain glass copper lantern"),
    ("P03", "passphrase", "the quick brown fox jumps over the lazy dog again"),
    # Securely generated random-like (hand-authored synthetic representatives)
    ("G01", "random_like", "7xK#mQ2vL9pA"),
    ("G02", "random_like", "Tz4!bW8$rN1qE6"),
    ("G03", "random_like", "f2Kd-9Lm!pQ7*vX3zB"),
    # Unicode examples
    ("U01", "unicode", "كلمةالمرورالقوية"),
    ("U02", "unicode", "café☕mañana2026"),
    ("U03", "unicode", "пароль-très-sûr-2026"),
]


# What each category is EXPECTED to demonstrate (used in the summary). These are
# qualitative expectations, not hard pass/fail thresholds (random-looking strings
# are never asserted to an exact score).
CATEGORY_EXPECTATION: dict[str, str] = {
    "common": "Should score very weak/weak; flagged as common or dictionary.",
    "sequential": "Should score weak; flagged as a sequence (and/or keyboard).",
    "repeated": "Should score weak; flagged as repeat / repeated block.",
    "substitution": "Should remain weak; leet substitutions are reversed by the estimator.",
    "word_year": "Should be weak/moderate despite mixed classes; word+year is predictable.",
    "passphrase": "Should score strong/very strong purely from length and unpredictability.",
    "random_like": "Should score moderate-to-very-strong; high per-character entropy.",
    "unicode": "Should be analyzed without error; strength varies with structure.",
}
