"""Entropy and guessability estimation.

This module deliberately keeps TWO different concepts separate, because
conflating them is a common and misleading error:

A. Theoretical random-generation entropy  ->  theoretical_entropy()
   H = L * log2(R), valid ONLY when each of the L characters is generated
   uniformly and independently from an alphabet of size R. For an
   *arbitrary user-entered* password we do NOT know the generation process,
   so applying this formula to it yields only a NAIVE THEORETICAL UPPER BOUND
   under the explicit (usually false) assumption of uniform randomness.

B. Estimated guessability  ->  guesswork_bits()
   Derived from an ordered-guessing estimator's guess count (zxcvbn). We report
   log2(guesses) as an "estimated guesswork" metric in bits. This is NOT a proven
   Shannon entropy; it is an estimate of resistance to ordered guessing attacks.

Character diversity is never treated as proof of randomness.
"""

from __future__ import annotations

import math
import unicodedata
from dataclasses import dataclass, field


# Naive alphabet sizes used ONLY for the theoretical upper-bound estimate.
_LOWER = 26
_UPPER = 26
_DIGITS = 10
# A conservative count of common ASCII symbols (printable, non-alphanumeric).
_SYMBOLS = 33
# Fallback per-character pool contribution for "other" Unicode (very rough).
_UNICODE_OTHER = 100


@dataclass
class TheoreticalEntropy:
    """Naive theoretical upper-bound entropy for a user-entered password.

    This is an UPPER BOUND under the assumption of uniform, independent random
    selection from the inferred character pool. Real user passwords are not
    uniformly random, so the realistic guessability (see guesswork_bits) is
    almost always far lower.
    """

    length: int
    pool_size: int
    bits: float
    pool_breakdown: dict[str, bool]
    assumptions: list[str] = field(default_factory=list)
    is_upper_bound: bool = True


def _codepoint_classes(password: str) -> dict[str, bool]:
    """Detect which broad character classes appear (Unicode-aware)."""
    classes = {
        "lower": False,
        "upper": False,
        "digit": False,
        "symbol": False,
        "unicode_other": False,
    }
    for ch in password:
        if ch.isascii():
            if ch.islower():
                classes["lower"] = True
            elif ch.isupper():
                classes["upper"] = True
            elif ch.isdigit():
                classes["digit"] = True
            elif ch.isprintable() and not ch.isspace():
                classes["symbol"] = True
            elif ch.isspace():
                classes["symbol"] = True  # whitespace widens the naive pool too
        else:
            # Non-ASCII (e.g. Arabic, accented, emoji): count as "other".
            classes["unicode_other"] = True
    return classes


def _pool_size(classes: dict[str, bool]) -> int:
    pool = 0
    if classes["lower"]:
        pool += _LOWER
    if classes["upper"]:
        pool += _UPPER
    if classes["digit"]:
        pool += _DIGITS
    if classes["symbol"]:
        pool += _SYMBOLS
    if classes["unicode_other"]:
        pool += _UNICODE_OTHER
    return pool


def theoretical_entropy(password: str) -> TheoreticalEntropy:
    """Compute the naive theoretical upper-bound entropy of a password.

    L is the number of Unicode code points. R is the inferred alphabet size.
    Returns H = L * log2(R) bits, clearly flagged as an upper bound.
    """
    length = len(password)
    classes = _codepoint_classes(password)
    pool = _pool_size(classes)
    if length == 0 or pool <= 1:
        bits = 0.0
    else:
        bits = length * math.log2(pool)
    assumptions = [
        "Assumes every character was chosen uniformly and independently at "
        "random from the inferred alphabet (R).",
        "This is a THEORETICAL UPPER BOUND; real user-chosen passwords are not "
        "uniformly random, so true guessability is usually much lower.",
        "The alphabet size R is inferred from the character classes present, "
        "not from the actual generator (which is unknown for typed passwords).",
    ]
    return TheoreticalEntropy(
        length=length,
        pool_size=pool,
        bits=round(bits, 2),
        pool_breakdown=classes,
        assumptions=assumptions,
        is_upper_bound=True,
    )


def generation_entropy(num_chars: int, alphabet_size: int) -> float:
    """Entropy of a password/token KNOWN to be generated uniformly.

    Use this only when the generation process is known (e.g. our own secure
    generator). H = L * log2(R).
    """
    if num_chars <= 0 or alphabet_size <= 1:
        return 0.0
    return round(num_chars * math.log2(alphabet_size), 2)


def guesswork_bits(guesses: float) -> float:
    """Convert an estimator's ordered guess count to bits: log2(guesses).

    Labelled elsewhere as an ESTIMATED GUESSWORK metric, not proven entropy.
    Overflow/edge-case safe. Returns 0.0 for guesses <= 1.
    """
    try:
        g = float(guesses)
    except (TypeError, ValueError):
        return 0.0
    if not math.isfinite(g) or g <= 1.0:
        return 0.0
    # log2 of an arbitrarily large float is fine; guard against inf.
    try:
        return round(math.log2(g), 2)
    except (ValueError, OverflowError):
        return 0.0


def bits_from_log10(log10_value: float) -> float:
    """Convert a base-10 log guess count to bits (log2). Edge-case safe."""
    try:
        v = float(log10_value)
    except (TypeError, ValueError):
        return 0.0
    if not math.isfinite(v) or v <= 0:
        return 0.0
    return round(v * math.log2(10), 2)
