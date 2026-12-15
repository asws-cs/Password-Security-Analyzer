"""Optional Have I Been Pwned (Pwned Passwords) breach check via k-anonymity.

Protocol (verified against the public Pwned Passwords range API):

  1. The user must EXPLICITLY request a breach check (never automatic).
  2. Compute SHA-1 of the exact password encoded as UTF-8 (in-process only).
  3. Uppercase hex; split into a 5-char prefix and a 35-char suffix.
  4. Send ONLY the 5-char prefix to https://api.pwnedpasswords.com/range/{prefix}
     with an Add-Padding header (hides response size) and a User-Agent header.
  5. Compare the returned suffixes to our suffix LOCALLY on the server.
  6. Return only a safe status and (when found) the occurrence count.

Privacy limitation (documented): the external service receives a hash prefix
(one of 1,048,576 buckets) plus normal request metadata (IP, TLS, User-Agent).
k-anonymity greatly reduces exposure but does NOT mean zero disclosure.

SHA-1 is used here ONLY because the lookup protocol requires it. SHA-1 is NOT
recommended for password storage.

We never log the full password, full hash, prefix, or suffix. We never persist
per-password results. An optional bounded in-memory cache stores only the raw
RANGE RESPONSE keyed by prefix, with a documented TTL.
"""

from __future__ import annotations

import hashlib
import re
import threading
import time
from dataclasses import dataclass

import requests


# Return statuses (the UI maps these to localized strings).
STATUS_NOT_CHECKED = "not_checked"
STATUS_FOUND = "found"
STATUS_NOT_FOUND = "not_found"
STATUS_UNAVAILABLE = "unavailable"

# A well-formed range line is exactly a 35-hex-char suffix, a colon, and a
# non-negative integer count (SHA-1 is 40 hex chars; 5 go in the prefix).
_RANGE_LINE_RE = re.compile(r"^[0-9A-F]{35}:\d+$")

# Bounded response handling: a genuine range response is at most a few tens of
# KiB even with padding. Reject anything far larger as malformed rather than
# parsing an unbounded body.
MAX_RANGE_BYTES = 2 * 1024 * 1024  # 2 MiB
MAX_RANGE_LINES = 100_000


@dataclass
class BreachResult:
    status: str
    count: int = 0          # occurrences, only meaningful when status == found
    message_en: str = ""
    message_ar: str = ""

    def to_dict(self) -> dict:
        return {
            "status": self.status,
            "count": int(self.count),
            "message_en": self.message_en,
            "message_ar": self.message_ar,
        }


class _RangeCache:
    """Bounded, TTL'd in-memory cache of RANGE responses keyed by prefix.

    Stores only the API's suffix:count text for a prefix. Never stores anything
    password-specific. Thread-safe for Flask's threaded dev server.
    """

    def __init__(self, max_size: int, ttl_seconds: int) -> None:
        self._max = max_size
        self._ttl = ttl_seconds
        self._lock = threading.Lock()
        self._store: dict[str, tuple[float, dict[str, int]]] = {}

    def get(self, prefix: str) -> dict[str, int] | None:
        now = time.monotonic()
        with self._lock:
            entry = self._store.get(prefix)
            if not entry:
                return None
            ts, suffixes = entry
            if now - ts > self._ttl:
                self._store.pop(prefix, None)
                return None
            return suffixes

    def put(self, prefix: str, suffixes: dict[str, int]) -> None:
        now = time.monotonic()
        with self._lock:
            # Evict oldest if at capacity.
            if len(self._store) >= self._max and prefix not in self._store:
                oldest = min(self._store.items(), key=lambda kv: kv[1][0])[0]
                self._store.pop(oldest, None)
            self._store[prefix] = (now, suffixes)

    def clear(self) -> None:
        with self._lock:
            self._store.clear()


class BreachChecker:
    """Encapsulates HIBP range lookups with timeouts, retries, and caching."""

    def __init__(
        self,
        api_base: str,
        user_agent: str,
        connect_timeout: float,
        read_timeout: float,
        add_padding: bool,
        max_retries: int,
        cache_size: int,
        cache_ttl: int,
        session: requests.Session | None = None,
    ) -> None:
        self._api_base = api_base
        self._user_agent = user_agent
        self._connect_timeout = connect_timeout
        self._read_timeout = read_timeout
        self._add_padding = add_padding
        self._max_retries = max(0, int(max_retries))
        self._session = session or requests.Session()
        self._cache = _RangeCache(cache_size, cache_ttl)

    # -- hashing -----------------------------------------------------------
    @staticmethod
    def _sha1_hex_upper(password: str) -> str:
        # SHA-1 is REQUIRED by the Pwned Passwords range protocol; it is used
        # here only as a lookup key for k-anonymity, never to store or protect a
        # password. usedforsecurity=False documents that intent and satisfies
        # static analyzers (CWE-327 does not apply to a protocol-mandated digest).
        return (
            hashlib.sha1(password.encode("utf-8"), usedforsecurity=False)
            .hexdigest()
            .upper()
        )

    # -- range parsing -----------------------------------------------------
    @staticmethod
    def _parse_range(text: str) -> dict[str, int] | None:
        """Parse a Pwned Passwords range body into {suffix: count}.

        Returns a dict of POSITIVE-count suffixes (documented ``:0`` padding
        entries are discarded) when the body is a WELL-FORMED range response, or
        ``None`` when the body is malformed/unparseable. A malformed body is NOT
        the same as "password absent": the caller maps ``None`` to
        ``unavailable`` and must never report it as ``not_found``.

        A body is well-formed only if it is non-empty and EVERY non-empty line
        matches ``<35-hex-uppercase>:<non-negative-int>``. An empty 200 body is
        treated as malformed, because a real range query always returns entries
        (and padding, when requested). A valid body may still yield an EMPTY dict
        when every entry is ``:0`` padding — that is a legitimate "not found".
        """
        # Bounded handling: refuse absurdly large bodies.
        if len(text) > MAX_RANGE_BYTES:
            return None

        lines = text.splitlines()
        if len(lines) > MAX_RANGE_LINES:
            return None

        non_empty = [ln.strip() for ln in lines if ln.strip()]
        if not non_empty:
            # Empty / whitespace-only 200 body: not a valid range response.
            return None

        suffixes: dict[str, int] = {}
        for line in non_empty:
            candidate = line.upper()
            if not _RANGE_LINE_RE.match(candidate):
                # A single malformed line invalidates the whole response.
                return None
            suffix, _, count_s = candidate.partition(":")
            count = int(count_s)
            if count > 0:  # discard documented :0 padding entries
                suffixes[suffix] = count
        return suffixes

    # -- network -----------------------------------------------------------
    def _fetch_range(self, prefix: str) -> dict[str, int] | None:
        cached = self._cache.get(prefix)
        if cached is not None:
            return cached

        headers = {
            "User-Agent": self._user_agent,
            "Accept": "text/plain",
        }
        if self._add_padding:
            headers["Add-Padding"] = "true"

        url = self._api_base + prefix  # fixed host; prefix is 5 hex chars
        attempts = self._max_retries + 1
        last_exc: Exception | None = None
        for _ in range(attempts):
            try:
                resp = self._session.get(
                    url,
                    headers=headers,
                    timeout=(self._connect_timeout, self._read_timeout),
                    verify=True,  # enforce TLS certificate verification
                )
                if resp.status_code == 200:
                    suffixes = self._parse_range(resp.text)
                    if suffixes is None:
                        # Malformed body: treat as unavailable and DO NOT cache,
                        # so a transient bad response cannot poison later lookups.
                        return None
                    self._cache.put(prefix, suffixes)
                    return suffixes
                # Any non-200 is treated as unavailable (no retry on 4xx).
                if 400 <= resp.status_code < 500:
                    return None
            except requests.RequestException as exc:  # timeout, DNS, TLS, etc.
                last_exc = exc
                continue
        _ = last_exc  # intentionally not logged (keeps URLs/metadata out of logs)
        return None

    # -- public ------------------------------------------------------------
    def check(self, password: str) -> BreachResult:
        if not password:
            return BreachResult(
                status=STATUS_NOT_CHECKED,
                message_en="No password provided for breach check.",
                message_ar="لم يتم تقديم كلمة مرور للفحص.",
            )

        digest = self._sha1_hex_upper(password)
        prefix, suffix = digest[:5], digest[5:]
        # Do not keep the full digest around longer than needed.
        del digest

        suffixes = self._fetch_range(prefix)
        if suffixes is None:
            return BreachResult(
                status=STATUS_UNAVAILABLE,
                message_en=(
                    "The breach-check service could not be reached. Offline "
                    "analysis is unaffected."
                ),
                message_ar=(
                    "تعذّر الوصول إلى خدمة فحص التسريبات. التحليل دون اتصال غير "
                    "متأثر."
                ),
            )

        count = suffixes.get(suffix, 0)
        if count > 0:
            return BreachResult(
                status=STATUS_FOUND,
                count=count,
                message_en=(
                    "This password appears in the Pwned Passwords dataset. It has "
                    "been exposed in known breaches and must not be used."
                ),
                message_ar=(
                    "تظهر كلمة المرور هذه في مجموعة Pwned Passwords. وقد كُشفت في "
                    "تسريبات معروفة ويجب عدم استخدامها."
                ),
            )
        return BreachResult(
            status=STATUS_NOT_FOUND,
            count=0,
            message_en=(
                "Not found in the Pwned Passwords dataset. This is NOT proof the "
                "password is safe or was never breached — only that it is not in "
                "this particular corpus."
            ),
            message_ar=(
                "غير موجود في مجموعة Pwned Passwords. هذا ليس دليلًا على أن كلمة "
                "المرور آمنة أو لم تُسرَّب مطلقًا، بل يعني فقط أنها ليست ضمن هذه "
                "المجموعة تحديدًا."
            ),
        )

    def clear_cache(self) -> None:
        self._cache.clear()


def build_checker_from_config(config) -> BreachChecker:
    """Factory that reads a Flask config object (or mapping)."""
    def cv(name, default=None):
        if hasattr(config, name):
            return getattr(config, name)
        if isinstance(config, dict):
            return config.get(name, default)
        return default

    return BreachChecker(
        api_base=cv("HIBP_API_BASE", "https://api.pwnedpasswords.com/range/"),
        user_agent=cv("HIBP_USER_AGENT", "Password-Security-Analyzer-Academic/1.0"),
        connect_timeout=cv("HIBP_CONNECT_TIMEOUT", 4.0),
        read_timeout=cv("HIBP_READ_TIMEOUT", 6.0),
        add_padding=cv("HIBP_ADD_PADDING", True),
        max_retries=cv("HIBP_MAX_RETRIES", 1),
        cache_size=cv("HIBP_CACHE_SIZE", 256),
        cache_ttl=cv("HIBP_CACHE_TTL_SECONDS", 300),
    )
