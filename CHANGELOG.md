# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). This project is an
educational graduation project and uses a simple version scheme
(`APP_VERSION` in `app/config.py`).

## [1.0.0] - 2026-12-15

First published version. The feature set below reflects the implementation as
verified for publication (137 passing tests; `pip-audit` clean).

### Features
- Pattern-aware **strength assessment** via zxcvbn (score 0–4, label, estimated
  guesses) on the complete input up to a benchmarked length of 128 characters,
  with an explicit **unavailable** state (no fabricated numbers) otherwise.
- **Pattern & dictionary detection** returning safe categories only (never a
  password fragment).
- **Theoretical entropy upper bound** (`H = L·log2(R)`) kept strictly separate
  from **estimated guesswork** (`log2(guesses)`).
- **Educational attack-time estimates** across four labelled scenarios, with
  optional per-scenario rate overrides.
- **Configurable policy evaluation** (length-focused / legacy composition /
  custom), independent of strength, with effective-policy validation.
- **Optional breach checking** via the Pwned Passwords k-anonymity range API
  (explicit request only; 5-char prefix; padding; malformed → unavailable).
- **Secure generation** of passwords (rejection sampling) and passphrases using
  Python's `secrets`, with honest entropy reporting.
- **Sanitized report export** (JSON + print) rebuilt field-by-field from an
  allowlist; no client free-text echoed.
- **Arabic RTL interface** with a light, professional dashboard layout, bilingual
  labels, accessibility features, and an in-app methodology page.
- Security controls: strict CSP, double-submit CSRF, parsed same-origin check,
  rate limiting, `Cache-Control: no-store`, and `secrets`-based secret handling.

### Publication hardening (this release)
- Marked the protocol-mandated SHA-1 in the breach checker
  `usedforsecurity=False` to document intent and clear the static-analysis
  (bandit `B324`) finding. No behavioural change — SHA-1 remains used **only** as
  the k-anonymity lookup key, never for storage.
- Added comprehensive documentation (`docs/`), technical diagrams
  (`docs/diagrams/`), real application screenshots (`docs/screenshots/`), a CI
  workflow, and repository hygiene/templates.

[1.0.0]: https://github.com/asws-cs/Password-Security-Analyzer/releases/tag/v1.0.0
