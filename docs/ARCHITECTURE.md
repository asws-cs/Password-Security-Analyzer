# Architecture

## Overview
A modular Flask application using the **application factory** pattern and
**blueprints**, with a clean separation between HTTP concerns (routes) and
domain logic (services). No database is used.

```
Browser (Arabic RTL UI, vanilla JS)
        │  POST JSON (+ X-CSRF-Token header, same-origin)
        ▼
Flask app (create_app)
  ├─ before_request: rate limit, JSON content-type, same-origin, CSRF
  ├─ after_request : security headers, CSP, no-store, CSRF cookie
  ├─ routes/web.py : GET /, GET /methodology  (render templates)
  └─ routes/api.py : POST /api/*              (JSON envelope)
        │
        ▼
services/ (pure domain logic)
  analyzer ──┬─ pattern_detector
             ├─ entropy
             ├─ attack_estimator
             └─ policy_checker
  breach_checker (optional, network)
  generator
  report_builder
        │
        ▼
data/ (bundled demonstration lists)
```

## Layers

### Configuration (`app/config.py`)
Centralized, environment-driven config classes (`development`, `testing`,
`production`) resolved by `resolve_config`. Holds limits, breach-check settings,
CSRF/rate-limit flags, and generator bounds. `SECRET_KEY` is read from the
environment with a dev-only runtime fallback.

### Application factory (`app/__init__.py`)
Creates the app, attaches a shared `BreachChecker` (holding the range cache) and
a `_RateLimiter` to `app.extensions`, registers request guards, security
headers, blueprints, and safe/consistent error handlers. Security-relevant
config (CSRF, rate limits) is read **per request** so tooling/tests can toggle
it after creation.

### Routes
- `web.py` renders `index.html` and `methodology.html`, injecting a per-request
  CSRF token shared with the cookie set in `after_request`.
- `api.py` exposes the JSON endpoints, each returning a consistent envelope
  (`{"ok": true, "data": ...}` / `{"ok": false, "error", "message"}`). The
  password is read only from the JSON body and dropped promptly.

### Services (domain logic)
Each service is a small, single-responsibility module with type hints on the
important functions:
- **analyzer** orchestrates the others and emits a single **sanitized** result
  via an explicit allowlist. It consumes and discards the raw zxcvbn object.
- **pattern_detector** translates zxcvbn matches into safe category findings and
  adds complementary local detectors; it never returns password substrings.
- **entropy** separates theoretical upper-bound entropy from estimated guesswork.
- **attack_estimator** converts guess counts to times under illustrative
  scenarios; it implements no attacks.
- **policy_checker** evaluates configurable policies independently of strength.
- **breach_checker** performs the optional HIBP k-anonymity lookup with caching.
- **generator** produces passwords/passphrases with `secrets`.
- **report_builder** assembles a sanitized report from the analysis result.

## Data flow for `POST /api/analyze`
1. `before_request` guards: rate limit → JSON content-type → same-origin →
   CSRF double-submit.
2. `api.analyze` validates the body (type, non-empty, length ≤ cap).
3. `analyzer.analyze`: run estimator → detect patterns → compute entropy →
   estimate times → evaluate policy → build suggestions.
4. Assemble the allowlisted result; drop password-derived references.
5. `after_request` sets `Cache-Control: no-store` and security headers.

## Why no database
The initial version analyzes transient input and intentionally persists nothing.
Avoiding a database keeps the privacy story simple and the scope practical, per
the project brief. The bounded in-memory range cache is the only state, and it
holds no password-specific data.
