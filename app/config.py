"""Centralized configuration for the Password Security Analyzer.

Configuration is environment-driven. No production secret is committed; a
development fallback secret is generated at runtime when SECRET_KEY is unset so
that the app still runs locally, but this fallback is never suitable for a
deployed instance (see README "Privacy model" and "Public deployment").
"""

from __future__ import annotations

import os
import secrets


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None:
        return default
    try:
        return int(raw)
    except (TypeError, ValueError):
        return default


class BaseConfig:
    """Shared defaults."""

    # Application / schema identity (surfaced in reports for reproducibility).
    APP_NAME = "Password Security Analyzer"
    APP_VERSION = "1.0.0"
    SCHEMA_VERSION = "1.0"

    # Flask / security.
    # SECRET_KEY: read from the environment. The runtime fallback below keeps
    # local development working but must be overridden for any real deployment.
    SECRET_KEY = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
    DEBUG = False
    TESTING = False

    # Resource-protection ceiling for the password field. We support long
    # passphrases rather than imposing a short arbitrary limit, but cap input to
    # protect the server from pathological payloads. 1024 Unicode code points is
    # generous for any real passphrase while bounding CPU/memory use.
    MAX_PASSWORD_CODEPOINTS = _env_int("MAX_PASSWORD_CODEPOINTS", 1024)

    # Reject obviously oversized request bodies before parsing. The password is
    # the only large field; everything else is small config. 64 KiB is ample.
    MAX_CONTENT_LENGTH = _env_int("MAX_CONTENT_LENGTH", 64 * 1024)

    # Breach check (Have I Been Pwned Pwned Passwords range API).
    HIBP_ENABLED = _env_bool("HIBP_ENABLED", True)
    HIBP_API_BASE = "https://api.pwnedpasswords.com/range/"  # fixed hostname
    HIBP_USER_AGENT = os.environ.get(
        "HIBP_USER_AGENT", "Password-Security-Analyzer-Academic/1.0"
    )
    HIBP_CONNECT_TIMEOUT = float(os.environ.get("HIBP_CONNECT_TIMEOUT", "4.0"))
    HIBP_READ_TIMEOUT = float(os.environ.get("HIBP_READ_TIMEOUT", "6.0"))
    HIBP_ADD_PADDING = _env_bool("HIBP_ADD_PADDING", True)
    HIBP_MAX_RETRIES = _env_int("HIBP_MAX_RETRIES", 1)
    # Bounded in-memory cache of *range* responses only (keyed by 5-char prefix).
    HIBP_CACHE_SIZE = _env_int("HIBP_CACHE_SIZE", 256)
    HIBP_CACHE_TTL_SECONDS = _env_int("HIBP_CACHE_TTL_SECONDS", 300)

    # Double-submit CSRF guard for JSON endpoints.
    CSRF_ENABLED = _env_bool("CSRF_ENABLED", True)

    # Simple per-process rate limiting for the analyze/breach endpoints.
    RATE_LIMIT_ENABLED = _env_bool("RATE_LIMIT_ENABLED", True)
    RATE_LIMIT_MAX_REQUESTS = _env_int("RATE_LIMIT_MAX_REQUESTS", 60)
    RATE_LIMIT_WINDOW_SECONDS = _env_int("RATE_LIMIT_WINDOW_SECONDS", 60)

    # Generator limits.
    GEN_MIN_LENGTH = 6
    GEN_MAX_LENGTH = 256
    PASSPHRASE_MIN_WORDS = 3
    PASSPHRASE_MAX_WORDS = 20


class DevelopmentConfig(BaseConfig):
    DEBUG = False  # debug stays OFF by default even in development


class TestingConfig(BaseConfig):
    TESTING = True
    CSRF_ENABLED = False
    RATE_LIMIT_ENABLED = False
    # Deterministic secret for the test client only.
    SECRET_KEY = "testing-secret-not-for-production"


class ProductionConfig(BaseConfig):
    # In production SECRET_KEY MUST come from the environment. We do not raise
    # here (the factory may be imported for tooling), but documentation makes
    # the requirement explicit.
    DEBUG = False


CONFIG_MAP = {
    "development": DevelopmentConfig,
    "testing": TestingConfig,
    "production": ProductionConfig,
}


def resolve_config(name: str | None = None) -> type[BaseConfig]:
    """Resolve a config class by name, defaulting to development."""
    key = (name or os.environ.get("FLASK_CONFIG") or "development").strip().lower()
    return CONFIG_MAP.get(key, DevelopmentConfig)
