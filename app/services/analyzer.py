"""Analysis orchestrator.

Combines the strength estimator (zxcvbn), pattern detection, entropy/guessability
estimates, attack-time estimates, and policy evaluation into a SINGLE SANITIZED
result dictionary suitable for JSON serialization.

Critical privacy rule enforced here: the returned dict is built from an explicit
ALLOWLIST of fields. It NEVER contains the original password, any matched
substring/token, or any password-derived hash. The raw zxcvbn result object
(which includes `password` and token-bearing `sequence` entries) is consumed
internally and discarded; only safe, derived values leave this module.

Calibrated guessability honesty (see docs/METHODOLOGY.md):
  * zxcvbn is a pattern-aware ordered-guessing estimator. Its scoring cost grows
    roughly quadratically with input length, so we analyze the COMPLETE input
    only up to a benchmarked limit (ANALYSIS_MAX_LEN). Beyond that limit, and
    whenever zxcvbn is unavailable, we report calibrated guessability as
    EXPLICITLY UNAVAILABLE rather than (a) estimating on a prefix and calling it
    a "lower bound" (not true for pattern-aware estimates) or (b) fabricating a
    number from the character pool. The independent checks — length, full-input
    pattern detection, the theoretical entropy upper bound, and policy — remain
    available in every case.
"""

from __future__ import annotations

import math

from . import attack_estimator as ae
from . import entropy as ent
from . import pattern_detector as pd
from . import policy_checker as pc

try:
    from zxcvbn import zxcvbn as _zxcvbn
    _ZXCVBN_AVAILABLE = True
except Exception:  # pragma: no cover - exercised only if dependency missing
    _zxcvbn = None
    _ZXCVBN_AVAILABLE = False


SCORE_LABELS = {
    0: ("Very weak", "ضعيفة جدًا"),
    1: ("Weak", "ضعيفة"),
    2: ("Moderate", "متوسطة"),
    3: ("Strong", "قوية"),
    4: ("Very strong", "قوية جدًا"),
}

# Label shown when calibrated guessability was not computed.
UNAVAILABLE_LABEL = ("Not estimated", "غير مُقدَّرة")

# Benchmarked estimator limit. zxcvbn's scoring is ~O(n^2); measured worst-case
# (alternating two-character repeat) runtimes on the development machine were
# ~41 ms at 72 chars, ~98 ms at 96, ~243 ms at 128, and ~0.5 s at 160, rising to
# multiple seconds past 512. 128 keeps the worst case well under ~0.25 s while
# comfortably covering realistic passphrases; it is NOT raised to the 1024-char
# input ceiling, which would allow multi-second CPU spikes on pathological input.
ANALYSIS_MAX_LEN = 128


class AnalysisError(ValueError):
    """Raised for invalid analysis input (maps to HTTP 422)."""


def _display_score_100(score: int, guesses_log10: float) -> int:
    """Map (score, guesses_log10) to a 0-100 PRESENTATION value.

    This is a presentation mapping for the progress bar, NOT an independently
    calibrated probability. It is banded by the zxcvbn score so it can never
    contradict the textual label, and interpolated within the band by the
    log10 guess count for finer granularity.
    """
    score = max(0, min(4, int(score)))
    band_lo = score * 20
    windows = {0: (0, 3), 1: (3, 6), 2: (6, 8), 3: (8, 10), 4: (10, 14)}
    lo, hi = windows[score]
    g = max(lo, min(hi, guesses_log10))
    frac = 0.0 if hi == lo else (g - lo) / (hi - lo)
    return int(round(band_lo + frac * 20))


def _guesses_display(guesses_log10: float) -> str:
    """Human-friendly magnitude string for guess count (no huge integers)."""
    if guesses_log10 <= 0:
        return "< 10"
    if guesses_log10 < 6:
        return f"~ 10^{guesses_log10:.1f} (about {int(10 ** min(guesses_log10, 9)):,})"
    return f"~ 10^{guesses_log10:.1f}"


# Reasons calibrated guessability can be unavailable, with bilingual notes.
REASON_ESTIMATOR_MISSING = "estimator_missing"
REASON_INPUT_TOO_LONG = "input_too_long"

_UNAVAILABLE_NOTES = {
    REASON_ESTIMATOR_MISSING: (
        "The calibrated strength estimator (zxcvbn) is unavailable on this "
        "server, so pattern-aware guessability and attack-time estimates were "
        "not computed. Length, pattern detection, the theoretical entropy upper "
        "bound, and the policy check are still shown. Strength is NOT presented "
        "as a number from the character count alone.",
        "المُقدِّر المُعاير (zxcvbn) غير متاح على هذا الخادم، لذلك لم تُحسب قابلية "
        "التخمين المدركة للأنماط ولا أزمنة الكسر. وتبقى معلومات الطول واكتشاف "
        "الأنماط والحدّ الأعلى النظري للإنتروبيا وفحص السياسة معروضة. ولا تُقدَّم "
        "القوة كرقم مستخرَج من عدد الأحرف وحده.",
    ),
    REASON_INPUT_TOO_LONG: (
        f"This input exceeds the benchmarked estimator limit of {ANALYSIS_MAX_LEN} "
        "characters, so pattern-aware guessability was NOT computed on the "
        "complete password (running the estimator on very long pathological "
        "inputs is prohibitively slow). Prefix-only timing is deliberately not "
        "shown, because it is not valid timing for the complete password. Length, "
        "full-input pattern detection, the theoretical entropy upper bound, and "
        "the policy check still cover the entire input.",
        f"يتجاوز هذا الإدخال الحدّ المُقاس للمُقدِّر وهو {ANALYSIS_MAX_LEN} حرفًا، لذلك "
        "لم تُحسب قابلية التخمين المدركة للأنماط على كلمة المرور الكاملة (تشغيل "
        "المُقدِّر على مدخلات طويلة شاذة بطيء للغاية). ولا يُعرض توقيت البادئة عمدًا "
        "لأنه ليس توقيتًا صحيحًا لكلمة المرور الكاملة. وتظل معلومات الطول واكتشاف "
        "الأنماط على كامل الإدخال والحدّ الأعلى النظري للإنتروبيا وفحص السياسة "
        "شاملةً للإدخال كله.",
    ),
}

_SCOPE_FULL = (
    "Full password analyzed by the calibrated estimator (zxcvbn).",
    "جرى تحليل كلمة المرور كاملة بواسطة المُقدِّر المُعاير (zxcvbn).",
)

# Stable reason codes carried in the result so other modules (e.g. the report
# builder) can regenerate the localized scope/availability text deterministically.
REASON_FULL = "full"


def estimation_texts(reason: str) -> tuple[str, str, str | None, str | None]:
    """Return (scope_en, scope_ar, availability_note_en, availability_note_ar).

    For the "full" reason there is no availability note (the estimate ran). For
    an unavailable reason the scope text and the availability note are the same
    explanatory message.
    """
    if reason == REASON_FULL:
        return _SCOPE_FULL[0], _SCOPE_FULL[1], None, None
    note = _UNAVAILABLE_NOTES.get(reason, _UNAVAILABLE_NOTES[REASON_ESTIMATOR_MISSING])
    return note[0], note[1], note[0], note[1]


def _run_estimator(password: str) -> dict:
    """Run zxcvbn on the COMPLETE password when within the benchmarked limit.

    Returns a dict with ``scope`` == "full" (score/guesses/sequence present) or
    "unavailable" (plus a ``reason``). We never estimate on a truncated prefix
    and we never fabricate a guess count from the character pool.
    """
    if not (_ZXCVBN_AVAILABLE and _zxcvbn is not None):
        return {"scope": "unavailable", "reason": REASON_ESTIMATOR_MISSING}
    if len(password) > ANALYSIS_MAX_LEN:
        return {"scope": "unavailable", "reason": REASON_INPUT_TOO_LONG}
    try:
        # Raise zxcvbn's own default (72) to our benchmarked limit so the
        # COMPLETE password within that limit is analyzed, not a 72-char prefix.
        raw = _zxcvbn(password, max_length=ANALYSIS_MAX_LEN)
    except ValueError:
        # Defensive: a future/library length guard below our limit.
        return {"scope": "unavailable", "reason": REASON_ESTIMATOR_MISSING}
    return {
        "scope": "full",
        "score": int(raw.get("score", 0)),
        "guesses_log10": float(raw.get("guesses_log10", 0.0)),
        "sequence": raw.get("sequence", []),
    }


# ---------------------------------------------------------------------------
# Suggestions. Each suggestion carries a stable machine `code`; the report
# builder regenerates the localized text from this catalog by code, so no
# client-submitted free text is ever echoed into a report.
# ---------------------------------------------------------------------------
SUGGESTION_CATALOG: dict[str, dict] = {
    "length": {
        "text_en": (
            "Use a longer password or passphrase; length is the single biggest "
            "factor in guessing resistance."
        ),
        "text_ar": (
            "استخدم كلمة مرور أو عبارة مرور أطول؛ فالطول هو العامل الأهم في مقاومة "
            "التخمين."
        ),
    },
    "avoid_dictionary": {
        "text_en": (
            "Avoid dictionary words and common passwords; attackers try these "
            "first. Prefer several unrelated random words."
        ),
        "text_ar": (
            "تجنّب كلمات القاموس وكلمات المرور الشائعة؛ فهي أول ما يجربه المهاجمون. "
            "يُفضَّل عدة كلمات عشوائية غير مترابطة."
        ),
    },
    "avoid_sequence": {
        "text_en": (
            "Avoid sequences and keyboard walks (abc, 123, qwerty); they add "
            "little resistance."
        ),
        "text_ar": (
            "تجنّب التسلسلات ومسارات لوحة المفاتيح (abc، 123، qwerty)؛ فهي لا تضيف "
            "مقاومة تُذكر."
        ),
    },
    "avoid_repeat": {
        "text_en": (
            "Avoid repeating characters or blocks; repetition barely increases "
            "the search space."
        ),
        "text_ar": "تجنّب تكرار الأحرف أو المقاطع؛ فالتكرار لا يزيد مساحة البحث إلا قليلًا.",
    },
    "avoid_date": {
        "text_en": (
            "Avoid dates and years (birthdays, graduation years); they are highly "
            "predictable."
        ),
        "text_ar": "تجنّب التواريخ والسنوات (أعياد الميلاد، سنوات التخرج)؛ فهي متوقَّعة جدًا.",
    },
    "avoid_leet": {
        "text_en": (
            "Predictable substitutions (a->@, e->3) do not fool modern crackers; "
            "rely on length and randomness instead."
        ),
        "text_ar": (
            "الاستبدالات المتوقَّعة (a->@، e->3) لا تخدع أدوات الكسر الحديثة؛ اعتمد "
            "على الطول والعشوائية بدلًا منها."
        ),
    },
    "already_strong": {
        "text_en": (
            "This password is already strong. Keep it unique per account and store "
            "it in a reputable password manager."
        ),
        "text_ar": (
            "كلمة المرور هذه قوية بالفعل. اجعلها فريدة لكل حساب واحفظها في مدير كلمات "
            "مرور موثوق."
        ),
    },
    "estimator_unavailable": {
        "text_en": (
            "A calibrated strength score was not computed for this input; rely on "
            "the pattern, length, and policy findings and prefer a long, "
            "unpredictable passphrase."
        ),
        "text_ar": (
            "لم تُحسب درجة قوة مُعايَرة لهذا الإدخال؛ اعتمد على نتائج الأنماط والطول "
            "والسياسة وفضّل عبارة مرور طويلة يصعب توقّعها."
        ),
    },
    "universal_mfa": {
        "text_en": (
            "Never reuse passwords across accounts, and enable multi-factor "
            "authentication where available."
        ),
        "text_ar": (
            "لا تُعِد استخدام كلمات المرور عبر الحسابات، وفعّل المصادقة متعددة العوامل "
            "حيثما توفّرت."
        ),
    },
}


def _suggestion(code: str) -> dict:
    entry = SUGGESTION_CATALOG[code]
    return {"code": code, "text_en": entry["text_en"], "text_ar": entry["text_ar"]}


def _build_suggestions(
    score: int | None,
    length: int,
    findings: list[pd.Finding],
    guessability_available: bool,
) -> list[dict]:
    """Generate safe, bilingual improvement suggestions (no password content)."""
    codes: list[str] = []
    categories = {f.category for f in findings}

    if length < 12:
        codes.append("length")
    if "common_password" in categories or "dictionary" in categories:
        codes.append("avoid_dictionary")
    if "sequence" in categories or "spatial" in categories:
        codes.append("avoid_sequence")
    if "repeat" in categories or "repeated_block" in categories:
        codes.append("avoid_repeat")
    if "date" in categories:
        codes.append("avoid_date")
    if "leet" in categories:
        codes.append("avoid_leet")

    if not guessability_available:
        codes.append("estimator_unavailable")
    elif score is not None and score >= 3 and not codes:
        codes.append("already_strong")

    codes.append("universal_mfa")  # universal guidance
    return [_suggestion(c) for c in codes]


def analyze(
    password: str,
    policy_preset: str | None = "length_focused",
    policy_custom: dict | None = None,
    custom_attack_rates: dict | None = None,
    max_codepoints: int = 1024,
) -> dict:
    """Analyze a password and return a SANITIZED result dict.

    Raises AnalysisError for invalid input (empty or oversized). The password is
    not modified, stored, or echoed.
    """
    if password is None or not isinstance(password, str):
        raise AnalysisError("Password must be a string.")
    if len(password) == 0:
        raise AnalysisError("Password must not be empty.")
    if len(password) > max_codepoints:
        raise AnalysisError(
            f"Password exceeds the maximum of {max_codepoints} characters."
        )

    est = _run_estimator(password)
    guessability_available = est["scope"] == "full"

    # Patterns always run on the FULL input. zxcvbn's match sequence enriches
    # them when available; otherwise local detectors cover the whole password.
    findings = pd.detect_patterns(password, est.get("sequence"))

    # Theoretical entropy upper bound (always honest and available).
    theo = ent.theoretical_entropy(password)
    brute = ae.brute_force_space(theo.pool_size, theo.length)

    if guessability_available:
        score = est["score"]
        guesses_log10 = round(float(est["guesses_log10"]), 2)
        label_en, label_ar = SCORE_LABELS.get(score, SCORE_LABELS[0])
        display_100 = _display_score_100(score, guesses_log10)
        guesses_display = _guesses_display(guesses_log10)
        guess_bits = ent.bits_from_log10(guesses_log10)
        analyzed_length = theo.length
        availability_reason = REASON_FULL
        scope_en, scope_ar, avail_note_en, avail_note_ar = estimation_texts(REASON_FULL)
        estimator_name = "zxcvbn"

        try:
            guesses = 10 ** min(guesses_log10, 300)  # cap exponent to avoid overflow
        except OverflowError:
            guesses = float("inf")
        scenarios = ae.estimate_times(guesses, custom_attack_rates)
        attack_scenarios = [
            {
                "key": s.key,
                "label_en": s.label_en,
                "label_ar": s.label_ar,
                "guesses_per_second": s.guesses_per_second,
                "rate_source": s.rate_source,
                "time_seconds_log10": (
                    round(math.log10(s.seconds), 2)
                    if s.seconds not in (0, float("inf")) and s.seconds > 0
                    else None
                ),
                "human_en": s.human_en,
                "human_ar": s.human_ar,
                "explanation_en": s.explanation_en,
                "explanation_ar": s.explanation_ar,
            }
            for s in scenarios
        ]
        attack_note_en = attack_note_ar = None
    else:
        reason = est.get("reason", REASON_ESTIMATOR_MISSING)
        score = None
        guesses_log10 = None
        label_en, label_ar = UNAVAILABLE_LABEL
        display_100 = None
        guesses_display = "—"
        guess_bits = None
        analyzed_length = 0
        availability_reason = reason
        scope_en, scope_ar, avail_note_en, avail_note_ar = estimation_texts(reason)
        estimator_name = "unavailable"
        attack_scenarios = []
        attack_note_en, attack_note_ar = avail_note_en, avail_note_ar

    # Policy (independent of strength, always available).
    policy = pc.evaluate_policy(password, policy_preset, policy_custom)

    suggestions = _build_suggestions(
        score, theo.length, findings, guessability_available
    )

    # Assemble the SANITIZED result via an explicit allowlist.
    result = {
        "schema_version": "1.0",
        "estimator": estimator_name,
        "guessability_available": guessability_available,
        "password_length": theo.length,  # length only; never the password
        "strength": {
            "available": guessability_available,
            "score": score,
            "label_en": label_en,
            "label_ar": label_ar,
            "display_score_100": display_100,
            "guesses_log10": guesses_log10,
            "guesses_display": guesses_display,
            "analyzed_length": analyzed_length,
            "availability_reason": availability_reason,
            "estimation_scope_en": scope_en,
            "estimation_scope_ar": scope_ar,
            "availability_note_en": avail_note_en,
            "availability_note_ar": avail_note_ar,
            "display_mapping_note_en": (
                "display_score_100 is a presentation mapping for the UI meter, "
                "banded by the estimator score; it is NOT an independently "
                "calibrated probability."
            ),
            "display_mapping_note_ar": (
                "القيمة display_score_100 هي تحويل عرضي لمؤشر الواجهة، مقسّم وفق "
                "درجة المُقدِّر، وليست احتمالًا معايَرًا بشكل مستقل."
            ),
        },
        "patterns": pd.safe_categories(findings),
        "entropy": {
            "theoretical_upper_bound_bits": theo.bits,
            "theoretical_pool_size": theo.pool_size,
            "theoretical_is_upper_bound": True,
            "theoretical_assumptions": theo.assumptions,
            "guesswork_bits": guess_bits,
            "guesswork_note_en": (
                "guesswork_bits = log2(estimated ordered guesses). It estimates "
                "resistance to ordered guessing, NOT proven Shannon entropy. It "
                "is null when the calibrated estimator did not run."
            ),
            "guesswork_note_ar": (
                "guesswork_bits = log2(عدد التخمينات المرتَّبة المقدَّرة). وهو "
                "يقدّر مقاومة التخمين المرتَّب، وليس إنتروبيا شانون المُثبتة. ويكون "
                "فارغًا عند عدم تشغيل المُقدِّر المُعاير."
            ),
            "brute_force_space": brute,
        },
        "attack_available": guessability_available,
        "attack_scenarios": attack_scenarios,
        "attack_unavailable_note_en": attack_note_en,
        "attack_unavailable_note_ar": attack_note_ar,
        "attack_assumptions_en": (
            "Estimated times divide the estimator's ordered guess count by an "
            "illustrative guesses/second rate. Real rates depend on the hash "
            "algorithm, work factor, hardware, parallelism, rate limiting, MFA, "
            "and attacker strategy. No fixed rate represents every system."
        ),
        "attack_assumptions_ar": (
            "الأزمنة المقدَّرة تقسم عدد التخمينات المرتَّبة على معدل توضيحي "
            "للتخمينات في الثانية. وتعتمد المعدلات الحقيقية على خوارزمية التجزئة "
            "وعامل العمل والعتاد والتوازي وتقييد المحاولات والمصادقة الثنائية "
            "واستراتيجية المهاجم. ولا يمثّل أي معدل ثابت كل الأنظمة."
        ),
        "policy": policy.to_dict(),
        "suggestions": suggestions,
        "breach": {
            "status": "not_checked",
            "count": 0,
            "message_en": (
                "Breach check not performed. It is optional and runs only on an "
                "explicit request; it sends a 5-character hash prefix to an "
                "external service."
            ),
            "message_ar": (
                "لم يُجرَ فحص التسريبات. وهو اختياري ويُنفَّذ فقط عند طلب صريح، "
                "ويرسل بادئة تجزئة من 5 أحرف إلى خدمة خارجية."
            ),
        },
    }
    # Explicitly drop references to anything password-derived.
    del est, findings, theo, brute
    return result
