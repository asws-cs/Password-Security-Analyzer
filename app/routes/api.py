"""JSON API endpoints.

All endpoints return a consistent envelope:
    success -> {"ok": true, "data": {...}}
    failure -> {"ok": false, "error": "<code>", "message": "<human text>"}

Request bodies are strictly validated. The password is read from the JSON body
only, never from the URL/query string, and is never logged or echoed back.
Responses are assembled from the sanitized analysis result (an allowlist), so
no password, matched token, or hash can leak.
"""

from __future__ import annotations

import math

from flask import Blueprint, current_app, jsonify, request

from ..services import analyzer, generator, report_builder
from ..services.analyzer import AnalysisError
from ..services.attack_estimator import DEFAULT_SCENARIOS, MAX_USER_RATE, MIN_USER_RATE
from ..services.generator import GeneratorError, load_passphrase_words
from ..services.policy_checker import PRESETS, resolve_policy
from ..services.report_builder import ReportError

api_bp = Blueprint("api", __name__, url_prefix="/api")

# Supported option vocabularies (allowlists; unknown values are rejected).
_ALLOWED_PRESETS = set(PRESETS) | {"custom"}
_CUSTOM_INT_KEYS = {"min_length", "max_length"}
_CUSTOM_BOOL_KEYS = {
    "require_upper", "require_lower", "require_digit", "require_symbol",
    "reject_common", "allow_whitespace",
}
_CUSTOM_ALLOWED_KEYS = _CUSTOM_INT_KEYS | _CUSTOM_BOOL_KEYS
_LEN_MIN_BOUND = 1
_LEN_MAX_BOUND = 4096
_SCENARIO_KEYS = set(DEFAULT_SCENARIOS)


class _OptionError(ValueError):
    """Invalid request OPTION (not the password). Maps to HTTP 422."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _is_int(v: object) -> bool:
    # Booleans are a subclass of int in Python; reject them where an int is meant.
    return isinstance(v, int) and not isinstance(v, bool)


def _validate_policy_options(body: dict) -> tuple[str, dict | None]:
    """Validate policy_preset / policy_custom. Raises _OptionError on bad input."""
    preset = body.get("policy_preset", "length_focused")
    if not isinstance(preset, str):
        raise _OptionError("invalid_options", "'policy_preset' must be a string.")
    if preset not in _ALLOWED_PRESETS:
        raise _OptionError(
            "invalid_options",
            "'policy_preset' must be one of: " + ", ".join(sorted(_ALLOWED_PRESETS)) + ".",
        )

    custom = body.get("policy_custom")
    if custom is None:
        return preset, None
    if not isinstance(custom, dict):
        raise _OptionError("invalid_options", "'policy_custom' must be an object.")

    unknown = set(custom) - _CUSTOM_ALLOWED_KEYS
    if unknown:
        raise _OptionError(
            "invalid_options",
            "Unknown policy_custom keys: " + ", ".join(sorted(unknown)) + ".",
        )

    clean: dict = {}
    for key in _CUSTOM_INT_KEYS:
        if key in custom:
            val = custom[key]
            if not _is_int(val):
                raise _OptionError("invalid_options", f"policy_custom.{key} must be an integer.")
            if not (_LEN_MIN_BOUND <= val <= _LEN_MAX_BOUND):
                raise _OptionError(
                    "invalid_options",
                    f"policy_custom.{key} must be between {_LEN_MIN_BOUND} and {_LEN_MAX_BOUND}.",
                )
            clean[key] = val
    for key in _CUSTOM_BOOL_KEYS:
        if key in custom:
            val = custom[key]
            if not isinstance(val, bool):
                raise _OptionError("invalid_options", f"policy_custom.{key} must be a boolean.")
            clean[key] = val

    if "min_length" in clean and "max_length" in clean and clean["min_length"] > clean["max_length"]:
        raise _OptionError(
            "invalid_options", "policy_custom.min_length must not exceed max_length."
        )

    custom_out = clean or None
    # Validate the COMPLETE effective policy (defaults merged with the overrides)
    # using the SAME resolution path the analyzer uses, so an override cannot
    # create an unsatisfiable policy by conflicting with an INHERITED default
    # (e.g. custom max_length=5 vs the inherited min_length=12). An empty/missing
    # policy_custom resolves to the length-focused defaults (min 12, max 1024).
    effective = resolve_policy(preset, custom_out)
    emin = effective.get("min_length")
    emax = effective.get("max_length")
    if emin is not None and emax is not None and int(emin) > int(emax):
        raise _OptionError(
            "invalid_options",
            "Effective policy is unsatisfiable: the minimum length "
            f"({int(emin)}) exceeds the maximum length ({int(emax)}). "
            "Supply both min_length and max_length when overriding either.",
        )
    return preset, custom_out


def _validate_attack_rates(body: dict) -> dict | None:
    """Validate attack_rates overrides. Raises _OptionError on bad input."""
    rates = body.get("attack_rates")
    if rates is None:
        return None
    if not isinstance(rates, dict):
        raise _OptionError("invalid_options", "'attack_rates' must be an object.")

    unknown = set(rates) - _SCENARIO_KEYS
    if unknown:
        raise _OptionError(
            "invalid_options",
            "Unknown attack_rates scenario(s): " + ", ".join(sorted(unknown)) + ".",
        )

    clean: dict = {}
    for key, val in rates.items():
        if isinstance(val, bool) or not isinstance(val, (int, float)):
            raise _OptionError(
                "invalid_options", f"attack_rates.{key} must be a finite positive number."
            )
        try:
            fv = float(val)  # an arbitrarily large int overflows here
        except (OverflowError, ValueError):
            raise _OptionError(
                "invalid_options",
                f"attack_rates.{key} is out of the allowed range "
                f"[{MIN_USER_RATE:g}, {MAX_USER_RATE:g}].",
            )
        if not math.isfinite(fv):
            raise _OptionError(
                "invalid_options",
                f"attack_rates.{key} must be finite (NaN/Infinity are rejected).",
            )
        if not (MIN_USER_RATE <= fv <= MAX_USER_RATE):
            raise _OptionError(
                "invalid_options",
                f"attack_rates.{key} must be between {MIN_USER_RATE:g} and {MAX_USER_RATE:g}.",
            )
        clean[key] = fv
    return clean or None


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def _ok(data: dict, status: int = 200):
    resp = jsonify({"ok": True, "data": data})
    resp.status_code = status
    resp.headers["Cache-Control"] = "no-store"
    return resp


def _fail(code: str, message: str, status: int):
    resp = jsonify({"ok": False, "error": code, "message": message})
    resp.status_code = status
    resp.headers["Cache-Control"] = "no-store"
    return resp


def _get_json() -> dict | None:
    """Parse JSON safely; return None on malformed body."""
    try:
        data = request.get_json(force=False, silent=True)
    except Exception:
        return None
    if data is None or not isinstance(data, dict):
        return None
    return data


def _require_password(body: dict) -> tuple[str | None, object]:
    pw = body.get("password")
    if not isinstance(pw, str):
        return None, _fail("invalid_type", "Field 'password' must be a string.", 422)
    max_cp = current_app.config.get("MAX_PASSWORD_CODEPOINTS", 1024)
    if len(pw) == 0:
        return None, _fail("empty_password", "Field 'password' must not be empty.", 422)
    if len(pw) > max_cp:
        return None, _fail(
            "password_too_long",
            f"Password exceeds the maximum of {max_cp} characters.",
            422,
        )
    return pw, None


# ---------------------------------------------------------------------------
# POST /api/analyze
# ---------------------------------------------------------------------------
@api_bp.route("/analyze", methods=["POST"])
def analyze():
    body = _get_json()
    if body is None:
        return _fail("invalid_json", "Request body must be valid JSON object.", 400)

    pw, err = _require_password(body)
    if err is not None:
        return err

    try:
        policy_preset, policy_custom = _validate_policy_options(body)
        clean_rates = _validate_attack_rates(body)
    except _OptionError as exc:
        return _fail(exc.code, exc.message, 422)

    try:
        result = analyzer.analyze(
            pw,
            policy_preset=policy_preset,
            policy_custom=policy_custom,
            custom_attack_rates=clean_rates,
            max_codepoints=current_app.config.get("MAX_PASSWORD_CODEPOINTS", 1024),
        )
    except AnalysisError as exc:
        return _fail("invalid_input", str(exc), 422)
    finally:
        # Drop the local reference to the password promptly.
        pw = None

    return _ok(result)


# ---------------------------------------------------------------------------
# POST /api/breach-check
# ---------------------------------------------------------------------------
@api_bp.route("/breach-check", methods=["POST"])
def breach_check():
    if not current_app.config.get("HIBP_ENABLED", True):
        return _fail("breach_disabled", "Breach checking is disabled on this server.", 403)

    body = _get_json()
    if body is None:
        return _fail("invalid_json", "Request body must be valid JSON object.", 400)

    # Must be explicitly requested.
    if body.get("confirm") is not True:
        return _fail(
            "confirmation_required",
            "Breach check requires explicit confirmation (set 'confirm': true).",
            422,
        )

    pw, err = _require_password(body)
    if err is not None:
        return err

    checker = current_app.extensions["breach_checker"]
    try:
        result = checker.check(pw)
    except Exception:  # pragma: no cover - checker already handles network errs
        return _fail("breach_unavailable", "Breach check could not be completed.", 502)
    finally:
        pw = None

    # Only safe status + count are returned (no prefix/suffix/hash).
    return _ok(result.to_dict())


# ---------------------------------------------------------------------------
# POST /api/generate/password
# ---------------------------------------------------------------------------
@api_bp.route("/generate/password", methods=["POST"])
def generate_password():
    body = _get_json()
    if body is None:
        return _fail("invalid_json", "Request body must be valid JSON object.", 400)

    def _bool(name, default):
        v = body.get(name, default)
        return bool(v) if isinstance(v, bool) else default

    length = body.get("length", 16)
    if not isinstance(length, int) or isinstance(length, bool):
        return _fail("invalid_type", "Field 'length' must be an integer.", 422)

    try:
        gen = generator.generate_password(
            length=length,
            use_lower=_bool("use_lower", True),
            use_upper=_bool("use_upper", True),
            use_digits=_bool("use_digits", True),
            use_symbols=_bool("use_symbols", True),
            exclude_ambiguous=_bool("exclude_ambiguous", False),
            require_each_selected_class=_bool("require_each_selected_class", True),
            min_length=current_app.config.get("GEN_MIN_LENGTH", 6),
            max_length=current_app.config.get("GEN_MAX_LENGTH", 256),
        )
    except GeneratorError as exc:
        return _fail("invalid_options", str(exc), 422)

    return _ok(gen.to_public_dict())


# ---------------------------------------------------------------------------
# POST /api/generate/passphrase
# ---------------------------------------------------------------------------
@api_bp.route("/generate/passphrase", methods=["POST"])
def generate_passphrase():
    body = _get_json()
    if body is None:
        return _fail("invalid_json", "Request body must be valid JSON object.", 400)

    word_count = body.get("word_count", 5)
    if not isinstance(word_count, int) or isinstance(word_count, bool):
        return _fail("invalid_type", "Field 'word_count' must be an integer.", 422)

    separator = body.get("separator", "-")
    if not isinstance(separator, str):
        return _fail("invalid_type", "Field 'separator' must be a string.", 422)

    capitalize = bool(body.get("capitalize", False))

    words = load_passphrase_words()
    try:
        gen = generator.generate_passphrase(
            words=words,
            word_count=word_count,
            separator=separator,
            capitalize=capitalize,
            is_demo_list=True,
            min_words=current_app.config.get("PASSPHRASE_MIN_WORDS", 3),
            max_words=current_app.config.get("PASSPHRASE_MAX_WORDS", 20),
        )
    except GeneratorError as exc:
        return _fail("invalid_options", str(exc), 422)

    return _ok(gen.to_public_dict())


# ---------------------------------------------------------------------------
# POST /api/report  (sanitized report from a prior analysis result)
# ---------------------------------------------------------------------------
@api_bp.route("/report", methods=["POST"])
def report():
    """Build a sanitized report. Accepts either a password (re-analyzed) or a
    previously-returned analysis result. No password is persisted."""
    body = _get_json()
    if body is None:
        return _fail("invalid_json", "Request body must be valid JSON object.", 400)

    analysis = body.get("analysis")
    if analysis is not None:
        # A client-submitted analysis object is UNTRUSTED. Reconstruct the report
        # field by field against the strict schema (type/enum validation, nested
        # allowlists, unknown fields dropped, localized text regenerated from
        # server data). It is not authenticated evidence of a server analysis.
        if not isinstance(analysis, dict):
            return _fail("invalid_options", "'analysis' must be an object.", 422)
        try:
            rep = report_builder.build_report(
                analysis, include_breach=True, trusted=False
            )
        except ReportError as exc:
            return _fail("invalid_options", str(exc), 422)
        return _ok(rep)

    # Otherwise analyze a supplied password, then build the report from the
    # freshly-computed (trusted) result.
    pw, err = _require_password(body)
    if err is not None:
        return err
    try:
        policy_preset, policy_custom = _validate_policy_options(body)
    except _OptionError as exc:
        return _fail(exc.code, exc.message, 422)
    try:
        result = analyzer.analyze(
            pw,
            policy_preset=policy_preset,
            policy_custom=policy_custom,
            max_codepoints=current_app.config.get("MAX_PASSWORD_CODEPOINTS", 1024),
        )
    except AnalysisError as exc:
        return _fail("invalid_input", str(exc), 422)
    finally:
        pw = None

    rep = report_builder.build_report(result, include_breach=True, trusted=True)
    return _ok(rep)
