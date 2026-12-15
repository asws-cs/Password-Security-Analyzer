"""Pattern and dictionary weakness detection.

Two sources of findings are combined:

  1. zxcvbn's own match sequence (primary). We translate its matches into SAFE
     category records: pattern type, a human description, and the SPAN LENGTH of
     the match. We never copy zxcvbn's `token`, `matched_word`, or `base_token`
     fields, because those contain fragments of the original password.

  2. Complementary local detectors (added only where they provide clear value):
     repeated characters, repeated substrings, ascending/descending runs,
     keyboard walks, date/year patterns, and leet (character-substitution)
     normalisation hints, plus the bundled common-password demonstration list.

Every public function returns only non-reversible category information. No
function in this module returns any substring of the password.

Transformations (lowercasing, leet de-substitution) are applied ONLY to a
separate internal comparison copy; the original password is never mutated.
"""

from __future__ import annotations

import os
import re
import unicodedata
from dataclasses import dataclass, field


# ---------------------------------------------------------------------------
# Safe finding record
# ---------------------------------------------------------------------------
@dataclass
class Finding:
    category: str          # stable machine key, e.g. "repeat", "common_password"
    title_en: str
    title_ar: str
    detail_en: str
    detail_ar: str
    span_length: int = 0   # how many characters the pattern covers (not the text)
    source: str = "local"  # "zxcvbn" | "local"

    def to_safe_dict(self) -> dict:
        return {
            "category": self.category,
            "title_en": self.title_en,
            "title_ar": self.title_ar,
            "detail_en": self.detail_en,
            "detail_ar": self.detail_ar,
            "span_length": int(self.span_length),
            "source": self.source,
        }


# ---------------------------------------------------------------------------
# Common-password demonstration list (loaded once)
# ---------------------------------------------------------------------------
_DATA_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data")
_COMMON_FILE = os.path.join(_DATA_DIR, "common_passwords_sample.txt")

_common_cache: set[str] | None = None


def load_common_passwords() -> set[str]:
    global _common_cache
    if _common_cache is not None:
        return _common_cache
    words: set[str] = set()
    try:
        with open(_COMMON_FILE, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                words.add(line.lower())
    except OSError:
        words = set()
    _common_cache = words
    return words


# ---------------------------------------------------------------------------
# Internal comparison transforms (never mutate the original)
# ---------------------------------------------------------------------------
_LEET_MAP = str.maketrans(
    {
        "@": "a", "4": "a",
        "3": "e",
        "1": "i", "!": "i",
        "0": "o",
        "$": "s", "5": "s",
        "7": "t",
        "8": "b",
        "+": "t",
    }
)


def _comparison_form(password: str) -> str:
    """Build a separate lowercased, de-leeted comparison copy for matching."""
    nfc = unicodedata.normalize("NFC", password)
    return nfc.lower().translate(_LEET_MAP)


# Keyboard rows for walk detection (QWERTY) — compared against lowered copy.
_KEYBOARD_ROWS = [
    "`1234567890-=",
    "qwertyuiop[]\\",
    "asdfghjkl;'",
    "zxcvbnm,./",
]


def _has_keyboard_walk(lowered: str, min_len: int = 4) -> int:
    """Return the longest contiguous keyboard-row walk length (0 if none)."""
    best = 0
    n = len(lowered)
    if n < min_len:
        return 0
    for row in _KEYBOARD_ROWS:
        for direction in (row, row[::-1]):
            # slide a window: look for substrings of `lowered` that are
            # contiguous slices of the row
            i = 0
            while i < n:
                j = i
                # match as long as consecutive chars follow the row order
                while j + 1 < n:
                    a = direction.find(lowered[j])
                    b = direction.find(lowered[j + 1])
                    if a != -1 and b == a + 1:
                        j += 1
                    else:
                        break
                run = j - i + 1
                if run >= min_len:
                    best = max(best, run)
                i = j + 1
    return best


def _longest_sequential_run(password: str, min_len: int = 4) -> int:
    """Longest ascending/descending run by Unicode code point (abc, 123, cba)."""
    n = len(password)
    if n < min_len:
        return 0
    best = 1
    inc = 1
    dec = 1
    for i in range(1, n):
        delta = ord(password[i]) - ord(password[i - 1])
        if delta == 1:
            inc += 1
            dec = 1
        elif delta == -1:
            dec += 1
            inc = 1
        else:
            inc = 1
            dec = 1
        best = max(best, inc, dec)
    return best if best >= min_len else 0


def _longest_char_repeat(password: str, min_len: int = 3) -> int:
    """Longest run of a single repeated character (aaaa)."""
    n = len(password)
    if n == 0:
        return 0
    best = 1
    run = 1
    for i in range(1, n):
        if password[i] == password[i - 1]:
            run += 1
        else:
            run = 1
        best = max(best, run)
    return best if best >= min_len else 0


def _repeated_substring(password: str, min_block: int = 2) -> int:
    """Detect a short block repeated to fill the string (abcabcabc).

    Returns the repeated block length if the password is (block * k), k>=2,
    else 0. Uses the classic "is s a rotation of itself" trick safely.
    """
    n = len(password)
    if n < min_block * 2:
        return 0
    doubled = (password + password)[1:-1]
    if password in doubled:
        idx = doubled.find(password)
        block = idx + 1
        if block < n and n % block == 0 and block >= min_block:
            return block
    return 0


_YEAR_RE = re.compile(r"(?:19|20)\d{2}")
_DATE_RE = re.compile(r"\b\d{1,2}[/\-.]\d{1,2}[/\-.]\d{2,4}\b")


def _date_like(password: str) -> bool:
    if _YEAR_RE.search(password):
        return True
    if _DATE_RE.search(password):
        return True
    # bare 6-8 digit strings often encode ddmmyy / yyyymmdd
    if re.fullmatch(r"\d{6,8}", password):
        return True
    return False


# ---------------------------------------------------------------------------
# zxcvbn match translation
# ---------------------------------------------------------------------------
_ZXCVBN_TITLES = {
    "dictionary": (
        "Dictionary word",
        "كلمة من القاموس",
        "Contains a recognizable word or common password from a dictionary; "
        "attackers try these first.",
        "يحتوي على كلمة معروفة أو كلمة مرور شائعة من القاموس، والمهاجمون يجربونها أولًا.",
    ),
    "spatial": (
        "Keyboard pattern",
        "نمط لوحة مفاتيح",
        "Contains a keyboard walk (adjacent keys), which is highly predictable.",
        "يحتوي على مسار متجاور على لوحة المفاتيح، وهو متوقَّع للغاية.",
    ),
    "repeat": (
        "Repeated characters",
        "أحرف مكررة",
        "Contains repeated characters or blocks, which add little resistance.",
        "يحتوي على أحرف أو مقاطع مكررة لا تضيف مقاومة تُذكر.",
    ),
    "sequence": (
        "Sequential characters",
        "أحرف متسلسلة",
        "Contains an ascending or descending sequence (e.g. abc, 321).",
        "يحتوي على تسلسل تصاعدي أو تنازلي (مثل abc أو 321).",
    ),
    "regex": (
        "Predictable pattern",
        "نمط متوقَّع",
        "Matches a predictable regular pattern (such as recent years).",
        "يطابق نمطًا منتظمًا متوقَّعًا (مثل سنوات حديثة).",
    ),
    "date": (
        "Date-like pattern",
        "نمط يشبه التاريخ",
        "Contains a date or year, a very common and guessable choice.",
        "يحتوي على تاريخ أو سنة، وهو اختيار شائع يسهل تخمينه.",
    ),
    "bruteforce": (
        "Unstructured segment",
        "مقطع غير مُنظَّم",
        "A segment with no detected structure (treated as brute-force space).",
        "مقطع بلا بنية مكتشفة (يُعامل كمساحة تخمين شامل).",
    ),
}


def sequence_has_leet(sequence: list[dict]) -> bool:
    """True if the estimator detected leet (character-substitution) usage.

    Tied to zxcvbn's own l33t analysis within dictionary matches, so it does not
    false-positive on random strings that merely happen to contain '7', '@', etc.
    """
    for match in sequence or []:
        if match.get("pattern") == "dictionary" and match.get("l33t"):
            return True
    return False


def translate_zxcvbn_sequence(sequence: list[dict]) -> list[Finding]:
    """Translate zxcvbn matches into safe Findings (no tokens leaked)."""
    findings: list[Finding] = []
    for match in sequence or []:
        pattern = match.get("pattern", "bruteforce")
        try:
            span = int(match.get("j", 0)) - int(match.get("i", 0)) + 1
        except (TypeError, ValueError):
            span = 0
        # Skip "bruteforce" segments: they are the UNSTRUCTURED (good) portions
        # of the password that the estimator could not reduce, not weaknesses.
        if pattern == "bruteforce":
            continue
        titles = _ZXCVBN_TITLES.get(pattern, _ZXCVBN_TITLES["bruteforce"])
        detail_en = titles[2]
        detail_ar = titles[3]
        # Enrich dictionary matches with safe modifiers (no token).
        if pattern == "dictionary":
            if match.get("reversed"):
                detail_en += " (reversed)"
                detail_ar += " (معكوسة)"
            if match.get("l33t"):
                detail_en += " (with character substitutions)"
                detail_ar += " (مع استبدال أحرف)"
        findings.append(
            Finding(
                category=pattern,
                title_en=titles[0],
                title_ar=titles[1],
                detail_en=detail_en,
                detail_ar=detail_ar,
                span_length=max(span, 0),
                source="zxcvbn",
            )
        )
    return findings


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------
def detect_patterns(password: str, zxcvbn_sequence: list[dict] | None = None) -> list[Finding]:
    """Return a de-duplicated list of safe Findings for a password.

    Combines translated zxcvbn matches with complementary local detectors.
    Returns [] for empty input.
    """
    if not password:
        return []

    findings: list[Finding] = list(translate_zxcvbn_sequence(zxcvbn_sequence or []))
    seen_categories = {f.category for f in findings}

    cmp = _comparison_form(password)

    # Common-password demonstration list (exact match on comparison form).
    common = load_common_passwords()
    if cmp in common or password.lower() in common:
        if "common_password" not in seen_categories:
            findings.append(
                Finding(
                    category="common_password",
                    title_en="Common password",
                    title_ar="كلمة مرور شائعة",
                    detail_en=(
                        "Matches an entry in the bundled common-password "
                        "demonstration list (case/substitution-insensitive)."
                    ),
                    detail_ar=(
                        "يطابق مدخلًا في قائمة كلمات المرور الشائعة التجريبية "
                        "المضمَّنة (بغض النظر عن الحالة أو الاستبدال)."
                    ),
                    span_length=len(password),
                    source="local",
                )
            )
            seen_categories.add("common_password")

    # Repeated characters.
    rep = _longest_char_repeat(password)
    if rep and "repeat" not in seen_categories:
        findings.append(
            Finding(
                category="repeat",
                title_en="Repeated characters",
                title_ar="أحرف مكررة",
                detail_en=f"A single character repeats {rep} times in a row.",
                detail_ar=f"يتكرر حرف واحد {rep} مرات متتالية.",
                span_length=rep,
                source="local",
            )
        )
        seen_categories.add("repeat")

    # Repeated substring block.
    block = _repeated_substring(password)
    if block and "repeated_block" not in seen_categories:
        findings.append(
            Finding(
                category="repeated_block",
                title_en="Repeated block",
                title_ar="مقطع مكرر",
                detail_en=f"A short block of {block} characters repeats to fill the password.",
                detail_ar=f"مقطع قصير من {block} أحرف يتكرر لملء كلمة المرور.",
                span_length=len(password),
                source="local",
            )
        )
        seen_categories.add("repeated_block")

    # Sequential run.
    seq = _longest_sequential_run(password)
    if seq and "sequence" not in seen_categories:
        findings.append(
            Finding(
                category="sequence",
                title_en="Sequential characters",
                title_ar="أحرف متسلسلة",
                detail_en=f"An ascending/descending run of {seq} characters was found.",
                detail_ar=f"تم العثور على تسلسل تصاعدي/تنازلي بطول {seq} أحرف.",
                span_length=seq,
                source="local",
            )
        )
        seen_categories.add("sequence")

    # Keyboard walk.
    walk = _has_keyboard_walk(cmp)
    if walk and "spatial" not in seen_categories:
        findings.append(
            Finding(
                category="spatial",
                title_en="Keyboard pattern",
                title_ar="نمط لوحة مفاتيح",
                detail_en=f"A keyboard walk of {walk} adjacent keys was found.",
                detail_ar=f"تم العثور على مسار بطول {walk} من المفاتيح المتجاورة.",
                span_length=walk,
                source="local",
            )
        )
        seen_categories.add("spatial")

    # Date / year.
    if _date_like(password) and "date" not in seen_categories:
        findings.append(
            Finding(
                category="date",
                title_en="Date or year",
                title_ar="تاريخ أو سنة",
                detail_en="Contains a date-like or year pattern, which is easy to guess.",
                detail_ar="يحتوي على نمط يشبه التاريخ أو السنة، ويسهل تخمينه.",
                span_length=4,
                source="local",
            )
        )
        seen_categories.add("date")

    # Leet / common substitution hint — tied to the estimator's own l33t
    # detection within a dictionary match, so random strings that merely contain
    # characters like '7' or '@' are NOT falsely flagged.
    if sequence_has_leet(zxcvbn_sequence or []) and "leet" not in seen_categories:
        findings.append(
            Finding(
                category="leet",
                title_en="Character substitutions",
                title_ar="استبدالات الأحرف",
                detail_en=(
                    "Uses predictable substitutions (such as a->@, e->3, o->0, "
                    "s->$). Attackers routinely reverse these."
                ),
                detail_ar=(
                    "يستخدم استبدالات متوقَّعة (مثل a->@، e->3، o->0، s->$). "
                    "والمهاجمون يعكسونها بشكل روتيني."
                ),
                span_length=0,
                source="local",
            )
        )
        seen_categories.add("leet")

    return findings


def safe_categories(findings: list[Finding]) -> list[dict]:
    """Serialize findings to safe dicts (used by the API allowlist)."""
    return [f.to_safe_dict() for f in findings]
