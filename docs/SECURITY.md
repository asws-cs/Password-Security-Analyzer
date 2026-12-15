# Security controls

This document summarises the **implemented** security controls and their
locations in the code. For the threat model and residual risks see
[THREAT_MODEL.md](THREAT_MODEL.md); for how to **report** a vulnerability see the
repository-root [`SECURITY.md`](../SECURITY.md).

> This is an **educational** analysis tool, not an authentication system. It
> stores, verifies, and manages no credentials, and performs no attacks.

## Request guards (`app/__init__.py`, `before_request`)

| Control | Detail |
|---|---|
| **Rate limiting** | Per-process sliding-window limiter on `/api/*` (default 60 req / 60 s per client IP). Returns `429`. |
| **Strict content-type** | `POST /api/*` must be `application/json`, else `415`. |
| **Same-origin check** | When `Origin`/`Referer` is present, the **parsed** scheme + host:port are compared — not a string prefix — so `localhost.evil.com` / `localhost:80.evil.com` are rejected. A bad port cannot raise. Mismatch → `403`. |
| **Double-submit CSRF** | `X-CSRF-Token` header must equal the `csrf_token` cookie, compared with `secrets.compare_digest` (constant time). Missing/invalid → `403`. |

The CSRF token is **reused** across ordinary page loads (`web.py`), so visiting
`/methodology` does not rotate the cookie and invalidate an open tab; the cookie
is `SameSite=Strict`, `HttpOnly`, and the same per-request value is exposed to JS
via a `<meta>` tag.

## Response headers (`app/__init__.py`, `after_request`)

| Header | Value |
|---|---|
| `Content-Security-Policy` | `default-src 'self'`; `script-src 'self'` (no inline JS); `object-src 'none'`; `base-uri 'none'`; `frame-ancestors 'none'`; `form-action 'self'` |
| `X-Content-Type-Options` | `nosniff` |
| `X-Frame-Options` | `DENY` |
| `Referrer-Policy` | `no-referrer` |
| `Cross-Origin-Opener-Policy` | `same-origin` |
| `Permissions-Policy` | `geolocation=(), microphone=(), camera=(), payment=()` |
| `Cache-Control` | `no-store` on `/api/*` and the pages (sensitive responses) |

## Input validation (`app/routes/api.py`)

- The password is read **only** from the JSON body; type, non-empty, and length
  (`MAX_PASSWORD_CODEPOINTS`, default 1024) are enforced → `422` on violation.
- `MAX_CONTENT_LENGTH` (default 64 KiB) rejects oversized bodies early → `413`.
- Option validation rejects unknown keys, wrong types, booleans-as-ints, NaN/∞,
  and out-of-range values (including overflowing huge integers) with `422` —
  never a `500`.
- Custom policies are validated on the **merged effective** policy so an override
  cannot create an unsatisfiable configuration.

## Output sanitization

- **Analysis** (`services/analyzer.py`): the result is built from an explicit
  **allowlist**; the raw zxcvbn object (which contains the password and matched
  tokens) is consumed and discarded. No password, token, hash, prefix, or suffix
  is ever returned or logged.
- **Report** (`services/report_builder.py`): rebuilt **field by field** against a
  strict schema — only validated numbers/booleans/enumerated codes are copied;
  all text is regenerated server-side; unknown fields are dropped at every level.
  No client free-text is echoed. A client-submitted report is marked
  `client_submitted` and is explicitly **not** authenticated evidence.

## Breach check (`services/breach_checker.py`)

- Runs only on explicit request (`confirm: true`); sends a **5-char SHA-1
  prefix** only (k-anonymity); enforces TLS verification; bounded timeouts and
  one retry; discards `:0` padding; treats malformed/failed responses as
  `unavailable` **without caching** them. SHA-1 uses `usedforsecurity=False`
  (protocol requirement, not storage).

## Secure randomness (`services/generator.py`)

- All generation uses Python's **`secrets`** module; the `random` module is never
  used for generation. "Require each class" uses **rejection sampling** to keep
  the output distribution uniform.

## Secrets and configuration

- `SECRET_KEY` is read from the environment, with a dev-only random fallback
  generated at startup; **no production secret is committed**. `.env` is
  git-ignored; `.env.example` holds only safe placeholders.

## Defaults

- Flask **debug mode OFF**; dev server bound to `127.0.0.1`; no permissive CORS;
  no third-party scripts, fonts, or analytics.

## Static analysis (publication audit)

- **bandit** (`-r app evaluation run.py`): no Medium/High findings after marking
  the protocol-mandated SHA-1 `usedforsecurity=False`. The two remaining Low
  findings are false positives (a clearly-labelled test-only secret and a dataset
  description string).
- **pip-audit** (`-r requirements.txt`): **no known vulnerabilities**.
