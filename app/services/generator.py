"""Cryptographically secure password and passphrase generation.

Uses Python's `secrets` module exclusively. The `random` module is NEVER used
for generation here.

Password generation with "require each selected class" uses REJECTION SAMPLING
over the full selected alphabet: we draw a candidate of the requested length
uniformly from the combined alphabet and reject any candidate that does not
contain at least one character from each required class, then retry. This
preserves uniform sampling over the set of VALID outputs (every string meeting
the constraint is equally likely), unlike the common "force one of each then
shuffle" approach which biases the distribution.

Entropy is reported honestly:
  * Without class constraints: H = L * log2(R) over the selected alphabet.
  * With class constraints: the exact per-output entropy is log2(number of valid
    strings). We report this as an estimate and note it is slightly below the
    unconstrained L*log2(R); the reduction is tiny for realistic lengths.
"""

from __future__ import annotations

import math
import secrets
import string
from dataclasses import dataclass, field


LOWER = string.ascii_lowercase
UPPER = string.ascii_uppercase
DIGITS = string.digits
# A conservative, shell-safe symbol set.
SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?/"
# Characters that are visually ambiguous and optionally excluded.
AMBIGUOUS = set("Il1O0o|`'\"{}[]()/\\")


class GeneratorError(ValueError):
    """Raised for invalid generation options (maps to HTTP 422)."""


@dataclass
class GeneratedPassword:
    length: int
    alphabet_size: int
    entropy_bits: float
    entropy_note_en: str
    entropy_note_ar: str
    value: str  # NEVER serialized into reports/logs; returned to the UI only

    def to_public_dict(self) -> dict:
        return {
            "value": self.value,
            "length": self.length,
            "alphabet_size": self.alphabet_size,
            "entropy_bits": self.entropy_bits,
            "entropy_note_en": self.entropy_note_en,
            "entropy_note_ar": self.entropy_note_ar,
        }


@dataclass
class GeneratedPassphrase:
    word_count: int
    separator: str
    eligible_words: int
    entropy_bits: float
    entropy_note_en: str
    entropy_note_ar: str
    is_demo_list: bool
    value: str

    def to_public_dict(self) -> dict:
        return {
            "value": self.value,
            "word_count": self.word_count,
            "separator": self.separator,
            "eligible_words": self.eligible_words,
            "entropy_bits": self.entropy_bits,
            "entropy_note_en": self.entropy_note_en,
            "entropy_note_ar": self.entropy_note_ar,
            "is_demo_list": self.is_demo_list,
        }


def _build_alphabet(
    use_lower: bool,
    use_upper: bool,
    use_digits: bool,
    use_symbols: bool,
    exclude_ambiguous: bool,
) -> tuple[str, list[str]]:
    """Return (combined_alphabet, [required_class_strings]) after exclusions."""
    classes: list[str] = []
    if use_lower:
        classes.append(LOWER)
    if use_upper:
        classes.append(UPPER)
    if use_digits:
        classes.append(DIGITS)
    if use_symbols:
        classes.append(SYMBOLS)

    if exclude_ambiguous:
        classes = ["".join(c for c in cls if c not in AMBIGUOUS) for cls in classes]
        classes = [c for c in classes if c]  # drop any class emptied by exclusion

    combined = "".join(classes)
    return combined, classes


def generate_password(
    length: int = 16,
    use_lower: bool = True,
    use_upper: bool = True,
    use_digits: bool = True,
    use_symbols: bool = True,
    exclude_ambiguous: bool = False,
    require_each_selected_class: bool = True,
    min_length: int = 6,
    max_length: int = 256,
) -> GeneratedPassword:
    """Generate a secure random password. Raises GeneratorError on bad options."""
    if not isinstance(length, int):
        raise GeneratorError("Length must be an integer.")
    if length < min_length or length > max_length:
        raise GeneratorError(
            f"Length must be between {min_length} and {max_length}."
        )

    alphabet, classes = _build_alphabet(
        use_lower, use_upper, use_digits, use_symbols, exclude_ambiguous
    )
    if not alphabet:
        raise GeneratorError("At least one character set must be selected.")

    required_classes = classes if require_each_selected_class else []
    # A password can only contain one char per position, so we need at least as
    # many positions as required classes.
    if require_each_selected_class and length < len(required_classes):
        raise GeneratorError(
            f"Length {length} is too short to include all "
            f"{len(required_classes)} required character classes."
        )

    class_sets = [set(c) for c in required_classes]

    def draw() -> str:
        return "".join(secrets.choice(alphabet) for _ in range(length))

    candidate = draw()
    if class_sets:
        # Rejection sampling: retry until all required classes are present.
        # Bounded attempts guard against pathological configs (should never hit
        # for sane inputs; probability of failure is astronomically small).
        attempts = 0
        max_attempts = 10_000
        while not all(any(ch in cs for ch in candidate) for cs in class_sets):
            candidate = draw()
            attempts += 1
            if attempts >= max_attempts:
                raise GeneratorError(
                    "Could not satisfy class constraints; relax options or "
                    "increase length."
                )

    R = len(alphabet)
    unconstrained_bits = length * math.log2(R)

    if class_sets:
        valid = _count_valid_strings(length, [len(c) for c in required_classes], R)
        if valid > 0:
            entropy_bits = math.log2(valid)
        else:
            entropy_bits = unconstrained_bits
        note_en = (
            f"Entropy is log2(number of valid strings of length {length} over a "
            f"{R}-symbol alphabet that contain at least one character from each "
            f"of the {len(required_classes)} required classes). This is slightly "
            f"below the unconstrained {unconstrained_bits:.1f} bits; generation "
            f"uses rejection sampling, so every valid output is equally likely."
        )
        note_ar = (
            f"المحتوى المعلوماتي هو log2 لعدد السلاسل الصالحة بطول {length} على "
            f"أبجدية من {R} رمزًا تحتوي على حرف واحد على الأقل من كل فئة من الفئات "
            f"المطلوبة ({len(required_classes)}). وهو أقل قليلًا من الحد غير المقيَّد "
            f"({unconstrained_bits:.1f} بت)؛ وتُستخدم عينة الرفض فيكون كل ناتج صالح "
            f"متساوي الاحتمال."
        )
    else:
        entropy_bits = unconstrained_bits
        note_en = (
            f"Entropy = length x log2(alphabet size) = {length} x log2({R}). "
            f"Valid because each character is drawn independently and uniformly."
        )
        note_ar = (
            f"المحتوى المعلوماتي = الطول × log2(حجم الأبجدية) = {length} × log2({R})، "
            f"وهو صحيح لأن كل حرف يُسحب بشكل مستقل ومنتظم."
        )

    return GeneratedPassword(
        length=length,
        alphabet_size=R,
        entropy_bits=round(entropy_bits, 2),
        entropy_note_en=note_en,
        entropy_note_ar=note_ar,
        value=candidate,
    )


def _count_valid_strings(length: int, class_sizes: list[int], total: int) -> int:
    """Count length-L strings over `total` symbols containing >=1 from each class.

    Uses inclusion-exclusion over the required classes. Classes here are the
    selected character sets; they are disjoint by construction (lower/upper/
    digit/symbol do not overlap), so inclusion-exclusion over "missing class i"
    is exact: sum over subsets S of (-1)^|S| * (total - sum_{i in S} size_i)^L.
    """
    from itertools import combinations

    n = len(class_sizes)
    total_count = 0
    for k in range(n + 1):
        for combo in combinations(range(n), k):
            removed = sum(class_sizes[i] for i in combo)
            remaining = total - removed
            if remaining < 0:
                remaining = 0
            total_count += ((-1) ** k) * (remaining ** length)
    return max(total_count, 0)


# ---------------------------------------------------------------------------
# Passphrase
# ---------------------------------------------------------------------------
def generate_passphrase(
    words: list[str],
    word_count: int = 5,
    separator: str = "-",
    capitalize: bool = False,
    is_demo_list: bool = True,
    min_words: int = 3,
    max_words: int = 20,
) -> GeneratedPassphrase:
    """Generate a diceware-style passphrase using secrets over the word list."""
    if not isinstance(word_count, int):
        raise GeneratorError("Word count must be an integer.")
    if word_count < min_words or word_count > max_words:
        raise GeneratorError(f"Word count must be between {min_words} and {max_words}.")
    eligible = [w for w in words if w]
    n = len(eligible)
    if n < 2:
        raise GeneratorError("Word list is too small to generate a passphrase.")
    if not isinstance(separator, str) or len(separator) > 4:
        raise GeneratorError("Separator must be a string of at most 4 characters.")

    chosen = [secrets.choice(eligible) for _ in range(word_count)]
    if capitalize:
        chosen = [w.capitalize() for w in chosen]
    value = separator.join(chosen)

    per_word_bits = math.log2(n)
    entropy_bits = word_count * per_word_bits
    note_en = (
        f"Entropy = words x log2(list size) = {word_count} x log2({n}) = "
        f"{entropy_bits:.1f} bits. Each word is chosen independently and "
        f"uniformly with secrets.choice."
        + (
            " NOTE: this is a SMALL DEMONSTRATION word list, not production-grade; "
            "a larger vetted list (e.g. EFF Large Wordlist) gives more bits/word."
            if is_demo_list else ""
        )
    )
    note_ar = (
        f"المحتوى المعلوماتي = عدد الكلمات × log2(حجم القائمة) = {word_count} × "
        f"log2({n}) = {entropy_bits:.1f} بت. تُختار كل كلمة بشكل مستقل ومنتظم عبر "
        f"secrets.choice."
        + (
            " ملاحظة: هذه قائمة كلمات تجريبية صغيرة وليست للإنتاج؛ القوائم الأكبر "
            "الموثوقة (مثل قائمة EFF الكبيرة) تمنح بتات أكثر لكل كلمة."
            if is_demo_list else ""
        )
    )

    return GeneratedPassphrase(
        word_count=word_count,
        separator=separator,
        eligible_words=n,
        entropy_bits=round(entropy_bits, 2),
        entropy_note_en=note_en,
        entropy_note_ar=note_ar,
        is_demo_list=is_demo_list,
        value=value,
    )


# Word-list loader (cached).
import os

_WORDS_FILE = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "passphrase_words.txt")
_words_cache: list[str] | None = None


def load_passphrase_words() -> list[str]:
    global _words_cache
    if _words_cache is not None:
        return _words_cache
    words: list[str] = []
    try:
        with open(_WORDS_FILE, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                words.append(line)
    except OSError:
        words = []
    _words_cache = words
    return words
