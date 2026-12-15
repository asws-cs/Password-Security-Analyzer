"""Configurable password-policy evaluation.

Policy compliance is kept STRICTLY SEPARATE from strength. Passing a policy does
NOT prove a password is strong; composition rules can still permit predictable
passwords (e.g. "Password1!"), and a long passphrase can be strong without using
every character class. Changing policy settings never affects the independent
guessability estimate computed elsewhere.

Two presets are provided for comparison, plus a custom option:

  * "length_focused": a modern, length-first preset. Emphasises a long minimum
     and rejects common passwords; it does NOT mandate every character class.
  * "legacy_composition": the traditional "must contain upper+lower+digit+symbol"
     preset, provided to illustrate its weaknesses relative to length.

NOTE ON STANDARDS: these presets are INSPIRED BY widely-taught guidance (length
over forced composition). They are NOT claimed to be compliant with any specific
named standard/version. See docs/POLICY.md, which maps each implemented check to
the relevant idea and explicitly declines to assert certified compliance.
"""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass, field

from .pattern_detector import load_common_passwords


@dataclass
class PolicyCheck:
    key: str
    passed: bool
    required: bool
    message_en: str
    message_ar: str

    def to_dict(self) -> dict:
        return {
            "key": self.key,
            "passed": self.passed,
            "required": self.required,
            "message_en": self.message_en,
            "message_ar": self.message_ar,
        }


@dataclass
class PolicyResult:
    preset: str
    compliant: bool
    checks: list[PolicyCheck] = field(default_factory=list)
    note_en: str = ""
    note_ar: str = ""

    def to_dict(self) -> dict:
        return {
            "preset": self.preset,
            "compliant": self.compliant,
            "checks": [c.to_dict() for c in self.checks],
            "note_en": self.note_en,
            "note_ar": self.note_ar,
        }


# Preset definitions. Each flag is either a bool (require/forbid) or a number.
PRESETS: dict[str, dict] = {
    "length_focused": {
        "min_length": 12,
        "max_length": 1024,
        "require_upper": False,
        "require_lower": False,
        "require_digit": False,
        "require_symbol": False,
        "reject_common": True,
        "allow_whitespace": True,
        "label_en": "Length-focused (modern)",
        "label_ar": "يركّز على الطول (حديث)",
    },
    "legacy_composition": {
        "min_length": 8,
        "max_length": 1024,
        "require_upper": True,
        "require_lower": True,
        "require_digit": True,
        "require_symbol": True,
        "reject_common": True,
        "allow_whitespace": False,
        "label_en": "Legacy composition",
        "label_ar": "التركيبة التقليدية",
    },
}


def _classes(password: str) -> dict[str, bool]:
    has = {"upper": False, "lower": False, "digit": False, "symbol": False, "whitespace": False}
    for ch in password:
        if ch.isspace():
            has["whitespace"] = True
        elif ch.isdigit():
            has["digit"] = True
        elif ch.isalpha():
            if ch.islower():
                has["lower"] = True
            elif ch.isupper():
                has["upper"] = True
            else:
                # letters without case (e.g. Arabic) count as lower-equivalent
                has["lower"] = True
        elif ch.isprintable():
            has["symbol"] = True
    return has


def resolve_policy(preset: str | None, custom: dict | None) -> dict:
    """Resolve an effective policy config from a preset name and/or custom dict."""
    if preset == "custom" and custom:
        base = dict(PRESETS["length_focused"])  # sensible defaults
        for key in (
            "min_length", "max_length", "require_upper", "require_lower",
            "require_digit", "require_symbol", "reject_common", "allow_whitespace",
        ):
            if key in custom:
                base[key] = custom[key]
        base["label_en"] = "Custom policy"
        base["label_ar"] = "سياسة مخصصة"
        return base
    return dict(PRESETS.get(preset or "length_focused", PRESETS["length_focused"]))


def evaluate_policy(password: str, preset: str | None = "length_focused",
                    custom: dict | None = None) -> PolicyResult:
    """Evaluate a password against a resolved policy. Empty password -> non-compliant."""
    cfg = resolve_policy(preset, custom)
    length = len(password)
    classes = _classes(password)
    checks: list[PolicyCheck] = []

    def add(key: str, passed: bool, required: bool, en: str, ar: str) -> None:
        checks.append(PolicyCheck(key, passed, required, en, ar))

    # Minimum length.
    min_len = int(cfg.get("min_length", 0))
    add(
        "min_length",
        length >= min_len,
        True,
        f"At least {min_len} characters (found {length}).",
        f"لا يقل عن {min_len} حرفًا (الموجود {length}).",
    )

    # Optional maximum length.
    max_len = cfg.get("max_length")
    if max_len:
        add(
            "max_length",
            length <= int(max_len),
            True,
            f"At most {int(max_len)} characters.",
            f"لا يزيد عن {int(max_len)} حرفًا.",
        )

    # Composition requirements (only enforced when required).
    comp = [
        ("require_upper", "upper", "an uppercase letter", "حرف كبير"),
        ("require_lower", "lower", "a lowercase letter", "حرف صغير"),
        ("require_digit", "digit", "a digit", "رقم"),
        ("require_symbol", "symbol", "a symbol", "رمز"),
    ]
    for flag, cls, en_name, ar_name in comp:
        if cfg.get(flag):
            add(
                flag,
                classes[cls],
                True,
                f"Contains {en_name}.",
                f"يحتوي على {ar_name}.",
            )

    # Whitespace restriction.
    if not cfg.get("allow_whitespace", True):
        add(
            "no_whitespace",
            not classes["whitespace"],
            True,
            "No whitespace characters.",
            "لا يحتوي على مسافات.",
        )

    # Common-password rejection.
    if cfg.get("reject_common", False):
        common = load_common_passwords()
        norm = unicodedata.normalize("NFC", password).lower()
        is_common = bool(password) and norm in common
        add(
            "not_common",
            not is_common,
            True,
            "Not found in the bundled common-password demonstration list.",
            "غير موجود في قائمة كلمات المرور الشائعة التجريبية المضمَّنة.",
        )

    required_checks = [c for c in checks if c.required]
    compliant = bool(password) and all(c.passed for c in required_checks)

    return PolicyResult(
        preset=cfg.get("label_en", preset or "length_focused"),
        compliant=compliant,
        checks=checks,
        note_en=(
            "Policy compliance is independent of strength. Passing this policy "
            "does not prove the password resists guessing; a long passphrase can "
            "be strong without meeting every composition rule."
        ),
        note_ar=(
            "الامتثال للسياسة مستقل عن القوة. اجتياز هذه السياسة لا يثبت مقاومة "
            "كلمة المرور للتخمين؛ وقد تكون عبارة المرور الطويلة قوية دون استيفاء "
            "كل قواعد التركيبة."
        ),
    )


def available_presets() -> list[dict]:
    """Safe, UI-facing description of the available presets."""
    out = []
    for key, cfg in PRESETS.items():
        out.append(
            {
                "key": key,
                "label_en": cfg["label_en"],
                "label_ar": cfg["label_ar"],
                "min_length": cfg["min_length"],
                "requires_composition": any(
                    cfg[f] for f in ("require_upper", "require_lower", "require_digit", "require_symbol")
                ),
            }
        )
    return out
