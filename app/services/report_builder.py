"""Sanitized report construction via strict, schema-driven reconstruction.

A report is REBUILT FIELD BY FIELD against an explicit schema. The input object
(whether a freshly-computed server analysis or a client-submitted one) is treated
as UNTRUSTED structured data. For every field the builder:

  * copies only validated scalars (numbers, booleans, integers) within bounds,
    and enum/code strings drawn from fixed server vocabularies;
  * NEVER copies a free-text string from the input — every human-readable label,
    message, note, and explanation is regenerated from server-side data keyed by
    a validated scalar/enum/code (strength label by score, pattern text by
    category, policy message by check key, suggestion text by code, scenario
    label/explanation by scenario key, breach message by status);
  * drops unknown fields at every nesting level (top level, nested objects, and
    array items), so an injected field such as ``strength.password`` or
    ``breach.hash`` is simply never read;
  * drops array items whose required key/type is invalid, and rejects a
    malformed top-level scalar with ``ReportError`` (HTTP 422 at the API layer).

What this GUARANTEES: the output contains only server-defined text plus validated
numeric/enum fields. It does NOT, and does not claim to, "prove" that an
arbitrary free-text value is free of secrets — instead no client free text is
ever echoed. A client-submitted report is NOT authenticated evidence that a
server analysis actually produced those values; the report metadata says so.
"""

from __future__ import annotations

import math
from datetime import datetime, timezone

from .analyzer import (
    REASON_ESTIMATOR_MISSING,
    REASON_FULL,
    REASON_INPUT_TOO_LONG,
    SCORE_LABELS,
    SUGGESTION_CATALOG,
    UNAVAILABLE_LABEL,
    _guesses_display,
    estimation_texts,
)
from .attack_estimator import DEFAULT_SCENARIOS, humanize_seconds, scenario_explanation
from .policy_checker import PRESETS


APP_NAME = "Password Security Analyzer"
APP_VERSION = "1.0.0"

_MAX_LEN_BOUND = 1_000_000  # defensive ceiling for any length field
_MAX_PATTERNS = 64
_MAX_SCENARIOS = 16
_MAX_CHECKS = 32
_MAX_SUGGESTIONS = 32

_ALLOWED_REASONS = {REASON_FULL, REASON_ESTIMATOR_MISSING, REASON_INPUT_TOO_LONG}
_ALLOWED_SOURCES = {"zxcvbn", "local"}
_ALLOWED_RATE_SOURCES = {"illustrative_default", "user_configured"}
_ALLOWED_BREACH = {"not_checked", "found", "not_found", "unavailable"}
_ALLOWED_PRESET_LABELS = {cfg["label_en"] for cfg in PRESETS.values()} | {"Custom policy"}


class ReportError(ValueError):
    """Raised when a submitted analysis cannot be reconstructed safely (422)."""


# ---------------------------------------------------------------------------
# Server-defined text, keyed by stable scalars/enums (never from the client).
# ---------------------------------------------------------------------------
_ASSUMPTIONS = [
    "Assumes every character was chosen uniformly and independently at random "
    "from the inferred alphabet (R).",
    "This is a THEORETICAL UPPER BOUND; real user-chosen passwords are not "
    "uniformly random, so true guessability is usually much lower.",
    "The alphabet size R is inferred from the character classes present, not "
    "from the actual generator (which is unknown for typed passwords).",
]

_GUESSWORK_NOTE_EN = (
    "guesswork_bits = log2(estimated ordered guesses). It estimates resistance "
    "to ordered guessing, NOT proven Shannon entropy. It is null when the "
    "calibrated estimator did not run."
)
_GUESSWORK_NOTE_AR = (
    "guesswork_bits = log2(عدد التخمينات المرتَّبة المقدَّرة). وهو يقدّر مقاومة "
    "التخمين المرتَّب، وليس إنتروبيا شانون المُثبتة. ويكون فارغًا عند عدم تشغيل "
    "المُقدِّر المُعاير."
)

_BRUTE_NOTE = (
    "Naive brute-force bound R^L assuming a uniformly random target over the "
    "inferred alphabet. 'full_space' is the whole space; 'expected_guesses' is "
    "the average (half) — reported separately rather than halving every estimate."
)

_DISPLAY_NOTE_EN = (
    "display_score_100 is a presentation mapping for the UI meter, banded by the "
    "estimator score; it is NOT an independently calibrated probability."
)
_DISPLAY_NOTE_AR = (
    "القيمة display_score_100 هي تحويل عرضي لمؤشر الواجهة، مقسّم وفق درجة "
    "المُقدِّر، وليست احتمالًا معايَرًا بشكل مستقل."
)

_ATTACK_ASSUMPTIONS_EN = (
    "Estimated times divide the estimator's ordered guess count by an "
    "illustrative guesses/second rate. Real rates depend on the hash algorithm, "
    "work factor, hardware, parallelism, rate limiting, MFA, and attacker "
    "strategy. No fixed rate represents every system."
)
_ATTACK_ASSUMPTIONS_AR = (
    "الأزمنة المقدَّرة تقسم عدد التخمينات المرتَّبة على معدل توضيحي للتخمينات في "
    "الثانية. وتعتمد المعدلات الحقيقية على خوارزمية التجزئة وعامل العمل والعتاد "
    "والتوازي وتقييد المحاولات والمصادقة الثنائية واستراتيجية المهاجم. ولا يمثّل "
    "أي معدل ثابت كل الأنظمة."
)

_POLICY_NOTE_EN = (
    "Policy compliance is independent of strength. Passing this policy does not "
    "prove the password resists guessing; a long passphrase can be strong "
    "without meeting every composition rule."
)
_POLICY_NOTE_AR = (
    "الامتثال للسياسة مستقل عن القوة. اجتياز هذه السياسة لا يثبت مقاومة كلمة "
    "المرور للتخمين؛ وقد تكون عبارة المرور الطويلة قوية دون استيفاء كل قواعد "
    "التركيبة."
)

# Pattern category -> (title_en, title_ar, detail_en, detail_ar). Details are
# GENERIC (no echoed counts); the numeric span_length is carried separately.
_PATTERN_TEXT: dict[str, tuple[str, str, str, str]] = {
    "dictionary": (
        "Dictionary word", "كلمة من القاموس",
        "Contains a recognizable word or common password from a dictionary.",
        "يحتوي على كلمة معروفة أو كلمة مرور شائعة من القاموس.",
    ),
    "spatial": (
        "Keyboard pattern", "نمط لوحة مفاتيح",
        "Contains a keyboard walk (adjacent keys), which is highly predictable.",
        "يحتوي على مسار متجاور على لوحة المفاتيح، وهو متوقَّع للغاية.",
    ),
    "repeat": (
        "Repeated characters", "أحرف مكررة",
        "Contains repeated characters, which add little resistance.",
        "يحتوي على أحرف مكررة لا تضيف مقاومة تُذكر.",
    ),
    "repeated_block": (
        "Repeated block", "مقطع مكرر",
        "A short block repeats to fill the password.",
        "مقطع قصير يتكرر لملء كلمة المرور.",
    ),
    "sequence": (
        "Sequential characters", "أحرف متسلسلة",
        "Contains an ascending or descending sequence (e.g. abc, 321).",
        "يحتوي على تسلسل تصاعدي أو تنازلي (مثل abc أو 321).",
    ),
    "regex": (
        "Predictable pattern", "نمط متوقَّع",
        "Matches a predictable regular pattern (such as recent years).",
        "يطابق نمطًا منتظمًا متوقَّعًا (مثل سنوات حديثة).",
    ),
    "date": (
        "Date or year", "تاريخ أو سنة",
        "Contains a date or year, a very common and guessable choice.",
        "يحتوي على تاريخ أو سنة، وهو اختيار شائع يسهل تخمينه.",
    ),
    "common_password": (
        "Common password", "كلمة مرور شائعة",
        "Matches an entry in the bundled common-password demonstration list.",
        "يطابق مدخلًا في قائمة كلمات المرور الشائعة التجريبية المضمَّنة.",
    ),
    "leet": (
        "Character substitutions", "استبدالات الأحرف",
        "Uses predictable substitutions (such as a->@, e->3, o->0, s->$).",
        "يستخدم استبدالات متوقَّعة (مثل a->@، e->3، o->0، s->$).",
    ),
    "bruteforce": (
        "Unstructured segment", "مقطع غير مُنظَّم",
        "A segment with no detected structure.",
        "مقطع بلا بنية مكتشفة.",
    ),
}

# Policy check key -> (requirement_en, requirement_ar). Message is the
# requirement plus a server-generated satisfied/not-satisfied clause.
_POLICY_CHECK_TEXT: dict[str, tuple[str, str]] = {
    "min_length": ("the minimum length requirement", "شرط الحد الأدنى للطول"),
    "max_length": ("the maximum length limit", "حد الطول الأقصى"),
    "require_upper": ("an uppercase letter", "وجود حرف كبير"),
    "require_lower": ("a lowercase letter", "وجود حرف صغير"),
    "require_digit": ("a digit", "وجود رقم"),
    "require_symbol": ("a symbol", "وجود رمز"),
    "no_whitespace": ("no whitespace characters", "خلوّه من المسافات"),
    "not_common": ("absence from the common-password list", "عدم وجوده في قائمة الشائعة"),
}

# Breach status -> (message_en, message_ar). Count (when found) is a separate
# numeric field; the message does not embed it.
_BREACH_MESSAGES: dict[str, tuple[str, str]] = {
    "not_checked": (
        "Breach check not performed. It is optional and runs only on an explicit "
        "request.",
        "لم يُجرَ فحص التسريبات. وهو اختياري ويُنفَّذ فقط عند طلب صريح.",
    ),
    "found": (
        "This password appears in the Pwned Passwords dataset. It has been "
        "exposed in known breaches and must not be used.",
        "تظهر كلمة المرور هذه في مجموعة Pwned Passwords. وقد كُشفت في تسريبات "
        "معروفة ويجب عدم استخدامها.",
    ),
    "not_found": (
        "Not found in the Pwned Passwords dataset. This is NOT proof the password "
        "is safe or was never breached — only that it is not in this corpus.",
        "غير موجود في مجموعة Pwned Passwords. هذا ليس دليلًا على أن كلمة المرور "
        "آمنة أو لم تُسرَّب مطلقًا، بل يعني فقط أنها ليست ضمن هذه المجموعة.",
    ),
    "unavailable": (
        "The breach-check service could not be reached. Offline analysis is "
        "unaffected.",
        "تعذّر الوصول إلى خدمة فحص التسريبات. التحليل دون اتصال غير متأثر.",
    ),
}


# ---------------------------------------------------------------------------
# Scalar validators (raise ReportError on a bad value).
# ---------------------------------------------------------------------------
def _req_dict(v, field: str) -> dict:
    if not isinstance(v, dict):
        raise ReportError(f"'{field}' must be an object.")
    return v


def _as_int(v, field: str, lo: int | None = None, hi: int | None = None,
            nullable: bool = False, default: int | None = None):
    if v is None:
        if default is not None:
            return default
        if nullable:
            return None
        raise ReportError(f"'{field}' is required.")
    if isinstance(v, bool) or not isinstance(v, int):
        raise ReportError(f"'{field}' must be an integer.")
    if lo is not None and v < lo:
        raise ReportError(f"'{field}' must be >= {lo}.")
    if hi is not None and v > hi:
        raise ReportError(f"'{field}' must be <= {hi}.")
    return v


def _as_number(v, field: str, lo: float | None = None, hi: float | None = None,
               nullable: bool = False, default: float | None = None):
    if v is None:
        if default is not None:
            return default
        if nullable:
            return None
        raise ReportError(f"'{field}' is required.")
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        raise ReportError(f"'{field}' must be a number.")
    try:
        f = float(v)  # an arbitrarily large int overflows here
    except (OverflowError, ValueError):
        raise ReportError(f"'{field}' is out of range.")
    if not math.isfinite(f):
        raise ReportError(f"'{field}' must be finite.")
    if lo is not None and f < lo:
        raise ReportError(f"'{field}' must be >= {lo}.")
    if hi is not None and f > hi:
        raise ReportError(f"'{field}' must be <= {hi}.")
    return f


def _as_bool(v, field: str, default: bool | None = None) -> bool:
    if v is None and default is not None:
        return default
    if not isinstance(v, bool):
        raise ReportError(f"'{field}' must be a boolean.")
    return v


def _as_enum(v, allowed: set, field: str, nullable: bool = False, default=None):
    if v is None:
        if default is not None:
            return default
        if nullable:
            return None
        raise ReportError(f"'{field}' is required.")
    # Enum/code fields must be strings before any set membership test, so a list
    # or object value raises a safe ReportError instead of a TypeError ("unhashable").
    if not isinstance(v, str):
        raise ReportError(f"'{field}' must be a string.")
    if v not in allowed:
        raise ReportError(f"'{field}' has an unsupported value.")
    return v


def _str_in(v, allowed) -> bool:
    """True only if v is a string present in `allowed` (membership-safe)."""
    return isinstance(v, str) and v in allowed


def _seconds_from_log10(tsl: float | None) -> float | None:
    if tsl is None:
        return None
    try:
        return 10 ** min(float(tsl), 300)
    except (OverflowError, ValueError):
        return math.inf


# ---------------------------------------------------------------------------
# Section reconstructors.
# ---------------------------------------------------------------------------
def _rebuild_strength(src: dict, guessability_available: bool) -> dict:
    s = _req_dict(src.get("strength", {}), "strength")
    available = _as_bool(s.get("available"), "strength.available",
                         default=guessability_available)
    score = _as_int(s.get("score"), "strength.score", lo=0, hi=4, nullable=True)
    reason = _as_enum(
        s.get("availability_reason"), _ALLOWED_REASONS, "strength.availability_reason",
        nullable=True,
        default=(REASON_FULL if available else REASON_ESTIMATOR_MISSING),
    )
    guesses_log10 = _as_number(s.get("guesses_log10"), "strength.guesses_log10",
                               lo=0.0, nullable=True)
    display_100 = _as_int(s.get("display_score_100"), "strength.display_score_100",
                          lo=0, hi=100, nullable=True)
    analyzed_length = _as_int(s.get("analyzed_length"), "strength.analyzed_length",
                              lo=0, hi=_MAX_LEN_BOUND, nullable=True, default=0)

    label_en, label_ar = (SCORE_LABELS[score] if score is not None else UNAVAILABLE_LABEL)
    scope_en, scope_ar, note_en, note_ar = estimation_texts(reason)
    return {
        "available": available,
        "score": score,
        "label_en": label_en,
        "label_ar": label_ar,
        "display_score_100": display_100,
        "guesses_log10": guesses_log10,
        "guesses_display": _guesses_display(guesses_log10) if guesses_log10 is not None else "—",
        "analyzed_length": analyzed_length,
        "availability_reason": reason,
        "estimation_scope_en": scope_en,
        "estimation_scope_ar": scope_ar,
        "availability_note_en": note_en,
        "availability_note_ar": note_ar,
        "display_mapping_note_en": _DISPLAY_NOTE_EN,
        "display_mapping_note_ar": _DISPLAY_NOTE_AR,
    }


def _rebuild_patterns(src: dict) -> list[dict]:
    items = src.get("patterns")
    if items is None:
        return []
    if not isinstance(items, list):
        raise ReportError("'patterns' must be an array.")
    out: list[dict] = []
    for item in items[:_MAX_PATTERNS]:
        if not isinstance(item, dict):
            continue
        category = item.get("category")
        if not _str_in(category, _PATTERN_TEXT):
            continue  # unknown/invalid/non-string category -> drop
        try:
            span = _as_int(item.get("span_length"), "pattern.span_length",
                           lo=0, hi=_MAX_LEN_BOUND, nullable=True, default=0)
            source = _as_enum(item.get("source"), _ALLOWED_SOURCES, "pattern.source",
                              nullable=True, default="local")
        except ReportError:
            continue  # bad scalar in an item -> drop the item, not the report
        t_en, t_ar, d_en, d_ar = _PATTERN_TEXT[category]
        out.append({
            "category": category,
            "title_en": t_en, "title_ar": t_ar,
            "detail_en": d_en, "detail_ar": d_ar,
            "span_length": span,
            "source": source,
        })
    return out


def _rebuild_entropy(src: dict) -> dict:
    e = _req_dict(src.get("entropy", {}), "entropy")
    bfs = e.get("brute_force_space")
    bfs = bfs if isinstance(bfs, dict) else {}
    return {
        "theoretical_upper_bound_bits": _as_number(
            e.get("theoretical_upper_bound_bits"), "entropy.theoretical_upper_bound_bits",
            lo=0.0, nullable=True, default=0.0),
        "theoretical_pool_size": _as_int(
            e.get("theoretical_pool_size"), "entropy.theoretical_pool_size",
            lo=0, nullable=True, default=0),
        "theoretical_is_upper_bound": True,
        "theoretical_assumptions": list(_ASSUMPTIONS),
        "guesswork_bits": _as_number(e.get("guesswork_bits"), "entropy.guesswork_bits",
                                     lo=0.0, nullable=True),
        "guesswork_note_en": _GUESSWORK_NOTE_EN,
        "guesswork_note_ar": _GUESSWORK_NOTE_AR,
        "brute_force_space": {
            "pool_size": _as_int(bfs.get("pool_size"), "brute_force_space.pool_size",
                                 lo=0, nullable=True, default=0),
            "length": _as_int(bfs.get("length"), "brute_force_space.length",
                              lo=0, nullable=True, default=0),
            "full_space_log10": _as_number(bfs.get("full_space_log10"),
                                           "brute_force_space.full_space_log10",
                                           nullable=True, default=0.0),
            "expected_guesses_log10": _as_number(bfs.get("expected_guesses_log10"),
                                                 "brute_force_space.expected_guesses_log10",
                                                 nullable=True, default=0.0),
            "note": _BRUTE_NOTE,
        },
    }


def _rebuild_attack(src: dict, reason: str) -> dict:
    attack_available = _as_bool(src.get("attack_available"), "attack_available",
                                default=False)
    items = src.get("attack_scenarios") or []
    if not isinstance(items, list):
        raise ReportError("'attack_scenarios' must be an array.")
    scenarios: list[dict] = []
    for item in items[:_MAX_SCENARIOS]:
        if not isinstance(item, dict):
            continue
        key = item.get("key")
        if not _str_in(key, DEFAULT_SCENARIOS):
            continue
        try:
            rate = _as_number(item.get("guesses_per_second"), "scenario.guesses_per_second",
                              lo=0.0)
            if rate <= 0:
                continue
            rate_source = _as_enum(item.get("rate_source"), _ALLOWED_RATE_SOURCES,
                                   "scenario.rate_source", nullable=True,
                                   default="illustrative_default")
            tsl = _as_number(item.get("time_seconds_log10"), "scenario.time_seconds_log10",
                             nullable=True)
        except ReportError:
            continue
        cfg = DEFAULT_SCENARIOS[key]
        expl_en, expl_ar = scenario_explanation(key, rate, rate_source)
        seconds = _seconds_from_log10(tsl)
        scenarios.append({
            "key": key,
            "label_en": cfg["label_en"], "label_ar": cfg["label_ar"],
            "guesses_per_second": rate,
            "rate_source": rate_source,
            "time_seconds_log10": round(float(tsl), 2) if tsl is not None else None,
            "human_en": humanize_seconds(seconds, "en") if seconds is not None else "—",
            "human_ar": humanize_seconds(seconds, "ar") if seconds is not None else "—",
            "explanation_en": expl_en, "explanation_ar": expl_ar,
        })
    if attack_available:
        note_en = note_ar = None
    else:
        _, _, note_en, note_ar = estimation_texts(
            reason if reason != REASON_FULL else REASON_ESTIMATOR_MISSING
        )
    return {
        "attack_available": attack_available,
        "attack_scenarios": scenarios,
        "attack_unavailable_note_en": note_en,
        "attack_unavailable_note_ar": note_ar,
        "attack_assumptions_en": _ATTACK_ASSUMPTIONS_EN,
        "attack_assumptions_ar": _ATTACK_ASSUMPTIONS_AR,
    }


def _rebuild_policy(src: dict) -> dict:
    p = _req_dict(src.get("policy", {}), "policy")
    preset = _as_enum(p.get("preset"), _ALLOWED_PRESET_LABELS, "policy.preset",
                      nullable=True, default="Custom policy")
    compliant = _as_bool(p.get("compliant"), "policy.compliant", default=False)
    raw_checks = p.get("checks") or []
    if not isinstance(raw_checks, list):
        raise ReportError("'policy.checks' must be an array.")
    checks: list[dict] = []
    for item in raw_checks[:_MAX_CHECKS]:
        if not isinstance(item, dict):
            continue
        key = item.get("key")
        if not _str_in(key, _POLICY_CHECK_TEXT):
            continue
        try:
            passed = _as_bool(item.get("passed"), "check.passed", default=False)
            required = _as_bool(item.get("required"), "check.required", default=True)
        except ReportError:
            continue
        req_en, req_ar = _POLICY_CHECK_TEXT[key]
        checks.append({
            "key": key,
            "passed": passed,
            "required": required,
            "message_en": f"{'Satisfied' if passed else 'Not satisfied'}: {req_en}.",
            "message_ar": f"{'مستوفى' if passed else 'غير مستوفى'}: {req_ar}.",
        })
    return {
        "preset": preset,
        "compliant": compliant,
        "checks": checks,
        "note_en": _POLICY_NOTE_EN,
        "note_ar": _POLICY_NOTE_AR,
    }


def _rebuild_suggestions(src: dict) -> list[dict]:
    items = src.get("suggestions")
    if items is None:
        return []
    if not isinstance(items, list):
        raise ReportError("'suggestions' must be an array.")
    out: list[dict] = []
    for item in items[:_MAX_SUGGESTIONS]:
        if not isinstance(item, dict):
            continue
        code = item.get("code")
        if not _str_in(code, SUGGESTION_CATALOG):
            continue  # unknown/invalid/non-string code (or free-text-only item) -> drop
        entry = SUGGESTION_CATALOG[code]
        out.append({"code": code, "text_en": entry["text_en"], "text_ar": entry["text_ar"]})
    return out


def _rebuild_breach(src: dict) -> dict:
    b = src.get("breach")
    b = b if isinstance(b, dict) else {}
    status = _as_enum(b.get("status"), _ALLOWED_BREACH, "breach.status",
                      nullable=True, default="not_checked")
    count = _as_int(b.get("count"), "breach.count", lo=0, nullable=True, default=0)
    if status != "found":
        count = 0
    msg_en, msg_ar = _BREACH_MESSAGES[status]
    return {"status": status, "count": count, "message_en": msg_en, "message_ar": msg_ar}


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------
def build_report(analysis: dict, include_breach: bool = True,
                 trusted: bool = True) -> dict:
    """Build a sanitized JSON report by reconstructing fields from `analysis`.

    `trusted` only affects the metadata wording: a trusted report was built from
    a fresh server analysis; an untrusted one was reconstructed from a
    client-submitted object and is explicitly NOT authenticated evidence of a
    server analysis. The sanitization applied is identical either way.

    Raises ReportError on a malformed top-level scalar (the API maps this to 422).
    """
    if not isinstance(analysis, dict):
        raise ReportError("analysis must be an object.")

    schema_version = _as_enum(analysis.get("schema_version"), {"1.0"},
                              "schema_version", nullable=True, default="1.0")
    guessability_available = _as_bool(analysis.get("guessability_available"),
                                      "guessability_available", default=False)
    estimator = _as_enum(analysis.get("estimator"), {"zxcvbn", "unavailable"},
                         "estimator", nullable=True,
                         default=("zxcvbn" if guessability_available else "unavailable"))
    password_length = _as_int(analysis.get("password_length"), "password_length",
                              lo=0, hi=_MAX_LEN_BOUND, nullable=True, default=0)

    strength = _rebuild_strength(analysis, guessability_available)
    reason = strength["availability_reason"]

    report: dict = {
        "report_meta": {
            "application": APP_NAME,
            "application_version": APP_VERSION,
            "schema_version": schema_version,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "source": (
                "server_analysis" if trusted else "client_submitted"
            ),
            "authenticity_note_en": (
                "This report was generated from a fresh server-side analysis."
                if trusted else
                "This report was reconstructed from a client-submitted object. It "
                "is NOT authenticated evidence that a server analysis produced "
                "these values."
            ),
            "authenticity_note_ar": (
                "أُنشئ هذا التقرير من تحليل جرى على الخادم مباشرة."
                if trusted else
                "أُعيد بناء هذا التقرير من كائن مُرسَل من العميل، وهو ليس دليلًا "
                "موثّقًا على أن تحليلًا على الخادم أنتج هذه القيم."
            ),
            "sanitization_note_en": (
                "The report is reconstructed field by field: only validated "
                "numbers, booleans, and enumerated codes are copied; every label "
                "and message is regenerated from server data; unknown fields are "
                "dropped. No free-text value from the input is echoed. This does "
                "not claim to prove that arbitrary text is free of secrets — it "
                "simply never copies such text."
            ),
            "sanitization_note_ar": (
                "يُعاد بناء التقرير حقلًا بحقل: تُنسخ فقط الأرقام والقيم المنطقية "
                "والرموز المُعدَّدة المُتحقَّق منها، وتُعاد صياغة كل التسميات "
                "والرسائل من بيانات الخادم، وتُسقَط الحقول غير المعروفة. ولا يُعاد "
                "أي نص حر من الإدخال."
            ),
            "disclosure_note_en": (
                "This report contains NO password, generated secret, matched "
                "substring, or hash. It CAN still reveal characteristics such as "
                "the password length and strength label."
            ),
            "disclosure_note_ar": (
                "لا يحتوي هذا التقرير على كلمة المرور أو أي سر مُولَّد أو مقطع "
                "مطابق أو تجزئة. ومع ذلك قد يكشف خصائص مثل طول كلمة المرور ودرجة "
                "قوتها."
            ),
            "limitations_en": (
                "Estimates are educational. Guessability and cracking times are "
                "model-based approximations, not guarantees. 'Not found' in a "
                "breach check does not mean a password is safe."
            ),
            "limitations_ar": (
                "التقديرات تعليمية. وقابلية التخمين وأزمنة الكسر تقريبات قائمة على "
                "نماذج وليست ضمانات. و« غير موجود» في فحص التسريبات لا "
                "يعني أن كلمة المرور آمنة."
            ),
        },
        "schema_version": schema_version,
        "estimator": estimator,
        "guessability_available": guessability_available,
        "password_length": password_length,
        "strength": strength,
        "patterns": _rebuild_patterns(analysis),
        "entropy": _rebuild_entropy(analysis),
        "policy": _rebuild_policy(analysis),
        "suggestions": _rebuild_suggestions(analysis),
    }
    report.update(_rebuild_attack(analysis, reason))
    if include_breach:
        report["breach"] = _rebuild_breach(analysis)
    return report
