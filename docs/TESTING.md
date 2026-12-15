# Testing

The project ships an automated **pytest** suite. All tests use **synthetic
passwords only**, and every external (HIBP) call is mocked with the `responses`
library — **no real network calls are made during testing**.

## Running the tests

```bash
# from the project root, with the venv active (or use .venv\Scripts\python.exe)
python -m pytest            # quiet
python -m pytest -v         # verbose, per-test
```

## Verified result (this environment)

Run on **Windows 11, Python 3.13.2** on **2026-12-15**:

```
137 passed in ~0.76s
```

| Test file | Tests | Focus |
|---|---:|---|
| `tests/test_analyze.py` | 25 | Orchestration, sanitized allowlist, score/label mapping, unavailable states |
| `tests/test_api_validation.py` | 29 | Request validation, option validation, HTTP status codes (400/415/422/429) |
| `tests/test_breach.py` | 14 | HIBP match / no-match / padding / timeout / 4xx / malformed / caching (mocked) |
| `tests/test_entropy_attack.py` | 12 | Theoretical bound vs guesswork, brute-force space, time estimates, edge cases |
| `tests/test_generator.py` | 13 | `secrets`-based generation, rejection sampling, entropy, option limits |
| `tests/test_policy.py` | 9 | Preset and custom policy evaluation, independence from strength |
| `tests/test_privacy_api.py` | 12 | No password/token/hash in responses; `Cache-Control: no-store` |
| `tests/test_report_sanitization.py` | 14 | Field-by-field report reconstruction; injected fields dropped; untrusted input |
| `tests/test_security_csrf.py` | 9 | CSRF double-submit, same-origin (parsed) check, content-type enforcement |
| **Total** | **137** | |

> Counts are the number of `def test_*` functions per file and match the
> `137 passed` reported by pytest. Re-run the suite to reproduce; do not rely on
> a historical count.

## What the suite covers (mapped to features)

| Area | Status | Where |
|---|---|---|
| Application startup / factory | PASS | implicit via the test client fixture (`conftest.py`) |
| Password analysis orchestration | PASS | `test_analyze.py` |
| Entropy vs guessability | PASS | `test_entropy_attack.py` |
| Attack-time estimation + overrides | PASS | `test_entropy_attack.py`, `test_api_validation.py` |
| Policy evaluation (preset + custom) | PASS | `test_policy.py`, `test_api_validation.py` |
| Breach checking + failure handling | PASS (mocked) | `test_breach.py` |
| Password / passphrase generation | PASS | `test_generator.py` |
| Report export + sanitization | PASS | `test_report_sanitization.py` |
| Sensitive-data sanitization / privacy | PASS | `test_privacy_api.py` |
| Invalid-input handling (no 500s) | PASS | `test_api_validation.py` |
| CSRF / same-origin / content-type | PASS | `test_security_csrf.py` |
| Frontend behaviour | NOT AUTOMATED | verified manually in-browser (see `docs/screenshots/`) |

The **frontend** (vanilla JS) is not covered by automated tests; it was verified
manually in a real browser (screenshots in [`screenshots/`](screenshots/)).

## Configuration used by tests

Tests run under the `testing` config (`app/config.py → TestingConfig`), which
disables CSRF and rate limiting and uses a fixed, clearly-labelled test secret
(`"testing-secret-not-for-production"`) so the test client is deterministic.

## Continuous integration

A GitHub Actions workflow (`.github/workflows/ci.yml`) installs the pinned
dependencies and runs `pytest` on every push and pull request. External
breach-check behaviour is covered by the mocked tests, so CI needs no secrets and
makes no live network calls.
