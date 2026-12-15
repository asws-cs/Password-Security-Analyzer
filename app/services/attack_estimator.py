"""Educational estimated guessing-time calculator.

This is a MATHEMATICAL EDUCATIONAL ESTIMATOR, not a password-cracking platform.
It implements no attacks against any external service, account, login page, or
real user. It simply divides an estimated guess count by illustrative guessing
rates and formats the result.

Two kinds of guess counts are distinguished (passed in by the caller):

  * ordered guesses (pattern-aware): the estimator's (zxcvbn's) estimate of how
    many guesses an optimal ordered attack makes before hitting the password.
  * full search-space bound (naive brute force): R^L, the size of the whole
    space; an attacker would try at most this many and, on average, half. We
    report the FULL bound and separately note the expected (half) value instead
    of silently dividing every estimate by two.

Real-world rates depend on the hash algorithm, work factor, hardware,
parallelism, rate limiting, MFA, and attacker strategy. The rates below are
ILLUSTRATIVE DEFAULTS for teaching, not measurements of any specific system.
"""

from __future__ import annotations

import math
from dataclasses import dataclass


SECONDS_PER_MINUTE = 60
SECONDS_PER_HOUR = 3600
SECONDS_PER_DAY = 86400
SECONDS_PER_YEAR = 31_557_600  # Julian year (365.25 days)

# Practical bounds for a user-supplied guessing rate (guesses/second). Used by
# the API layer to reject nonsensical overrides (NaN, infinity, <= 0, absurd
# magnitudes) while still allowing a wide, defensible range for teaching.
MIN_USER_RATE = 1e-6
MAX_USER_RATE = 1e18

# Illustrative default guessing rates (guesses per second). Documented as
# teaching defaults. Each scenario separates a QUALITATIVE context (no specific
# number) from the DEFAULT-RATE claim, so that when a user overrides the rate the
# explanation does not keep asserting the illustrative default number.
DEFAULT_SCENARIOS: dict[str, dict] = {
    "online_throttled": {
        "label_en": "Online, rate-limited",
        "label_ar": "هجوم عبر الإنترنت مع تقييد المحاولات",
        "guesses_per_second": 100 / SECONDS_PER_HOUR,  # ~100 guesses/hour
        "context_en": (
            "An attacker guessing through a login form that enforces lockouts / "
            "throttling. MFA or account lockout would make even this optimistic "
            "for the attacker."
        ),
        "context_ar": (
            "مهاجم يجرّب عبر نموذج تسجيل دخول يفرض الإغلاق أو التقييد. ووجود "
            "المصادقة الثنائية أو قفل الحساب يجعل هذا متفائلًا لصالح المهاجم."
        ),
        "default_rate_en": "The illustrative default assumes ~100 guesses per hour.",
        "default_rate_ar": "يفترض الافتراضي التوضيحي نحو 100 محاولة في الساعة.",
    },
    "online_unthrottled": {
        "label_en": "Online, no effective rate limiting",
        "label_ar": "هجوم عبر الإنترنت بدون تقييد فعّال",
        "guesses_per_second": 10.0,
        "context_en": (
            "A service with weak or no throttling. Still bounded by network "
            "latency and server capacity."
        ),
        "context_ar": (
            "خدمة ذات تقييد ضعيف أو معدوم، ويظل مقيدًا بزمن الشبكة وقدرة الخادم."
        ),
        "default_rate_en": "The illustrative default assumes ~10 guesses/second.",
        "default_rate_ar": "يفترض الافتراضي التوضيحي نحو 10 محاولات في الثانية.",
    },
    "offline_slow_hash": {
        "label_en": "Offline, slow hash (e.g. bcrypt/argon2)",
        "label_ar": "هجوم دون اتصال على تجزئة بطيئة (مثل bcrypt/argon2)",
        "guesses_per_second": 1e4,  # 10k/s
        "context_en": (
            "Attacker has the password-hash database and cracks offline, but the "
            "hash is a deliberately slow, salted KDF with a high work factor."
        ),
        "context_ar": (
            "حصل المهاجم على قاعدة بيانات التجزئات ويكسرها دون اتصال، لكن دالة "
            "الاشتقاق بطيئة ومملّحة بعامل عمل مرتفع."
        ),
        "default_rate_en": "The illustrative default assumes ~10,000 guesses/second on capable hardware.",
        "default_rate_ar": "يفترض الافتراضي التوضيحي نحو 10,000 محاولة في الثانية على عتاد قادر.",
    },
    "offline_fast_hash": {
        "label_en": "Offline, fast hash (e.g. unsalted MD5/SHA-1)",
        "label_ar": "هجوم دون اتصال على تجزئة سريعة (مثل MD5/SHA-1 بلا ملح)",
        "guesses_per_second": 1e11,  # 100 billion/s — large GPU/ASIC cluster
        "context_en": (
            "Worst case: fast, unsalted hashes cracked on a large GPU/ASIC rig. "
            "This is why fast hashes must never be used to store passwords."
        ),
        "context_ar": (
            "أسوأ الحالات: تجزئات سريعة بلا ملح تُكسر على منظومة GPU/ASIC كبيرة، "
            "ولذلك يجب ألا تُستخدم التجزئات السريعة لتخزين كلمات المرور."
        ),
        "default_rate_en": "The illustrative default assumes ~1e11 guesses/second.",
        "default_rate_ar": "يفترض الافتراضي التوضيحي نحو 1e11 محاولة في الثانية.",
    },
}

# Appended (instead of the default-rate sentence) when a user overrides a rate.
_USER_RATE_NOTE_EN = (
    "Rate set by the user ({rate:g} guesses/second); the illustrative default "
    "rate is not used for this row."
)
_USER_RATE_NOTE_AR = (
    "المعدل مضبوط بقيمتك ({rate:g} محاولة/ثانية)؛ ولا يُستخدم المعدل الافتراضي "
    "التوضيحي في هذا الصف."
)


@dataclass
class ScenarioEstimate:
    key: str
    label_en: str
    label_ar: str
    guesses_per_second: float
    rate_source: str  # "illustrative_default" | "user_configured"
    seconds: float
    human_en: str
    human_ar: str
    explanation_en: str
    explanation_ar: str


def humanize_seconds(seconds: float, lang: str = "en") -> str:
    """Render a duration with sensible upper bounds instead of huge numbers."""
    if seconds is None or (isinstance(seconds, float) and math.isnan(seconds)):
        return "—"
    if seconds <= 0:
        return "instant" if lang == "en" else "فوري"
    if math.isinf(seconds):
        return "effectively forever" if lang == "en" else "عمليًا إلى الأبد"

    units_en = [
        (SECONDS_PER_YEAR, "year", "years"),
        (SECONDS_PER_DAY, "day", "days"),
        (SECONDS_PER_HOUR, "hour", "hours"),
        (SECONDS_PER_MINUTE, "minute", "minutes"),
        (1, "second", "seconds"),
    ]

    if seconds < 1:
        return "less than a second" if lang == "en" else "أقل من ثانية"

    years = seconds / SECONDS_PER_YEAR
    # Cap absurd magnitudes into readable bands.
    if years >= 1e12:
        return "trillions of years" if lang == "en" else "تريليونات السنين"
    if years >= 1e9:
        return "billions of years" if lang == "en" else "مليارات السنين"
    if years >= 1e6:
        return "millions of years" if lang == "en" else "ملايين السنين"
    if years >= 1e3:
        return f"{years/1e3:.0f} thousand years" if lang == "en" else f"{years/1e3:.0f} ألف سنة"
    if years >= 1:
        n = round(years)
        if lang == "en":
            return f"{n} year" + ("" if n == 1 else "s")
        return f"{n} سنة"

    for unit_seconds, sing_en, plur_en in units_en:
        if seconds >= unit_seconds:
            n = round(seconds / unit_seconds)
            if lang == "en":
                return f"{n} {sing_en if n == 1 else plur_en}"
            ar_map = {
                "second": "ثانية",
                "minute": "دقيقة",
                "hour": "ساعة",
                "day": "يوم",
            }
            return f"{n} {ar_map.get(sing_en, sing_en)}"
    return f"{seconds:.0f} seconds"


def scenario_explanation(key: str, rate: float, source: str) -> tuple[str, str]:
    """Build the (en, ar) explanation for a scenario, given its rate + source.

    Shared by estimate_times and the report builder so the two never drift. When
    the rate is user-configured the explanation states the user-supplied value
    instead of re-asserting the illustrative default.
    """
    cfg = DEFAULT_SCENARIOS[key]
    if source == "user_configured":
        return (
            cfg["context_en"] + " " + _USER_RATE_NOTE_EN.format(rate=rate),
            cfg["context_ar"] + " " + _USER_RATE_NOTE_AR.format(rate=rate),
        )
    return (
        cfg["context_en"] + " " + cfg["default_rate_en"],
        cfg["context_ar"] + " " + cfg["default_rate_ar"],
    )


def estimate_times(
    guesses: float,
    custom_rates: dict[str, float] | None = None,
) -> list[ScenarioEstimate]:
    """Estimate guessing time for a given ordered-guess count under scenarios.

    `guesses` should be the estimator's ordered guess count. `custom_rates` may
    override the illustrative default guesses-per-second for any scenario key;
    overridden scenarios are flagged as user_configured.
    """
    try:
        g = float(guesses)
    except (TypeError, ValueError):
        g = 0.0
    if not math.isfinite(g) or g < 0:
        g = 0.0

    custom_rates = custom_rates or {}
    results: list[ScenarioEstimate] = []
    for key, cfg in DEFAULT_SCENARIOS.items():
        override = custom_rates.get(key)
        if override is not None and math.isfinite(float(override)) and float(override) > 0:
            rate = float(override)
            source = "user_configured"
        else:
            rate = float(cfg["guesses_per_second"])
            source = "illustrative_default"
        expl_en, expl_ar = scenario_explanation(key, rate, source)
        seconds = g / rate if rate > 0 else math.inf
        results.append(
            ScenarioEstimate(
                key=key,
                label_en=cfg["label_en"],
                label_ar=cfg["label_ar"],
                guesses_per_second=rate,
                rate_source=source,
                seconds=seconds,
                human_en=humanize_seconds(seconds, "en"),
                human_ar=humanize_seconds(seconds, "ar"),
                explanation_en=expl_en,
                explanation_ar=expl_ar,
            )
        )
    return results


def brute_force_space(pool_size: int, length: int) -> dict:
    """Full naive brute-force search-space bound R^L (not divided by two).

    Returns both the full-space bound and the expected (half-space) guess count,
    labelled explicitly, plus their log10 representations for safe display.
    """
    if pool_size <= 1 or length <= 0:
        return {
            "pool_size": pool_size,
            "length": length,
            "full_space_log10": 0.0,
            "expected_guesses_log10": 0.0,
            "note": "Insufficient input for a brute-force bound.",
        }
    full_log10 = length * math.log10(pool_size)
    # Expected guesses under a uniform-random-target assumption is half the
    # space: log10(0.5 * R^L) = full_log10 + log10(0.5).
    expected_log10 = full_log10 + math.log10(0.5)
    return {
        "pool_size": pool_size,
        "length": length,
        "full_space_log10": round(full_log10, 2),
        "expected_guesses_log10": round(expected_log10, 2),
        "note": (
            "Naive brute-force bound R^L assuming a uniformly random target over "
            "the inferred alphabet. 'full_space' is the whole space; "
            "'expected_guesses' is the average (half) — reported separately "
            "rather than halving every estimate."
        ),
    }
