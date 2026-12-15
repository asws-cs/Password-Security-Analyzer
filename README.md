# Password Security Analyzer

[![CI](https://github.com/asws-cs/Password-Security-Analyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/asws-cs/Password-Security-Analyzer/actions/workflows/ci.yml)

**Academic project — *Password Security Analysis and Assessment*** (Cybersecurity
Technology Engineering graduation project).

A fourth-year Cybersecurity graduation project (**Project 15**). An **educational**
web application that assesses password strength, detects predictable patterns,
explains the difference between theoretical entropy and estimated guessability,
estimates cracking times under clearly-defined scenarios, optionally checks
exposure against *Have I Been Pwned* using k-anonymity, evaluates configurable
password policies, and generates secure passwords/passphrases with Python's
`secrets` module.

> **This application does not guarantee password security.** All strength,
> guessability, and cracking-time figures are model-based, educational
> estimates with explicitly stated assumptions and limitations.

The main interface is **Arabic (RTL)**; code identifiers and technical
documentation are in English, with English technical terms shown alongside
Arabic labels.

---

## Table of contents
- [Features](#features)
- [Screenshots](#screenshots)
- [Technology stack](#technology-stack)
- [Architecture & diagrams](#architecture--diagrams)
- [Supported Python version](#supported-python-version)
- [Installation](#installation)
- [Running the application](#running-the-application)
- [Running the tests](#running-the-tests)
- [Running the evaluation](#running-the-evaluation)
- [Offline behavior](#offline-behavior)
- [Breach-check behavior](#breach-check-behavior)
- [Privacy model](#privacy-model)
- [Public deployment](#public-deployment)
- [Known limitations](#known-limitations)
- [Troubleshooting](#troubleshooting)
- [Project structure](#project-structure)
- [Documentation](#documentation)
- [Academic context](#academic-context)
- [References consulted](#references-consulted)
- [License](#license)
- [Disclaimer](#disclaimer)

---

## Features
- **Strength assessment** using a maintained Python port of **zxcvbn** (score 0–4,
  label, estimated guesses with a `log10` representation). If zxcvbn is
  unavailable, or the input exceeds the benchmarked estimator limit, the result
  marks calibrated guessability **explicitly unavailable** (`estimator:
  "unavailable"`, `score: null`) rather than fabricating a number — the
  independent length, pattern, entropy-bound, and policy checks still run.
- **Pattern & dictionary detection**: repeated characters, repeated blocks,
  ascending/descending sequences, keyboard walks, common passwords, dictionary
  words, date/year patterns, and leet (character-substitution) usage. Only safe
  **categories** are returned — never any fragment of the password.
- **Entropy vs. guessability**, kept strictly separate: a naive *theoretical
  upper bound* (`H = L·log2(R)`, flagged as an upper bound) vs. an *estimated
  guesswork* metric (`log2(estimated_guesses)`).
- **Attack-scenario estimates** for four clearly-defined scenarios (online
  throttled / online unthrottled / offline slow hash / offline fast hash), each
  showing its assumed guesses-per-second, whether the rate is an illustrative
  default or user-configured, and its limitations.
- **Optional breach check** against the Pwned Passwords **range API**
  (k-anonymity, prefix-only lookup), disabled until explicitly requested.
- **Configurable policy evaluation** with two presets (length-focused and legacy
  composition) plus a custom option, kept independent of strength.
- **Secure generators** (password + diceware-style passphrase) using `secrets`,
  with honest entropy reporting and rejection sampling for class constraints.
- **Sanitized report export** (downloadable JSON + print view) built only from
  the sanitized analysis result.
- **Accessible, responsive, light professional dashboard UI** (RTL-first) with
  keyboard navigation, visible focus states, ARIA live regions, and a
  reduced-motion preference.

## Screenshots
Real screenshots of the running application (Arabic RTL). Full set in
[`docs/screenshots/`](docs/screenshots/).

| | |
|---|---|
| ![Main interface](docs/screenshots/01-main-interface.png) | ![Analysis](docs/screenshots/02-password-analysis.png) |
| Main interface | Strength + patterns |
| ![Entropy](docs/screenshots/03-strength-and-entropy.png) | ![Attack scenarios](docs/screenshots/04-attack-scenarios.png) |
| Entropy vs guessability | Attack-time scenarios |
| ![Policy](docs/screenshots/05-password-policy.png) | ![Breach + report](docs/screenshots/06-breach-and-report.png) |
| Policy evaluation | Breach check + sanitized report |
| ![Password generator](docs/screenshots/07-password-generator.png) | ![Passphrase generator](docs/screenshots/08-passphrase-generator.png) |
| Password generator | Passphrase generator |

> Captured at 1568×772 via browser automation. A dedicated mobile screenshot is
> not included (the capture viewport did not reflow); the UI uses responsive CSS.

## Technology stack
Versions are the ones pinned/verified during development (see
`requirements.txt`, `requirements-dev.txt`).

| Technology | Version | Purpose |
|---|---|---|
| Python | 3.13 (3.10+ expected) | Runtime |
| Flask | 3.1.3 | Web framework (application factory + blueprints) |
| zxcvbn | 4.5.0 | Pattern-aware strength estimation |
| requests | 2.34.2 | HIBP range (k-anonymity) lookups |
| HTML5 / CSS3 / vanilla JS | — | Frontend (no build step, no CDNs, no remote fonts, no analytics) |
| pytest | 9.2.0 | Test runner (dev) |
| responses | 0.26.3 | Mock HTTP in tests (dev; no live calls) |

## Architecture & diagrams
A modular Flask application (application factory + blueprints) with a clean split
between HTTP concerns (`routes/`) and domain logic (`services/`). **No
database** — analysis is transient and nothing password-specific is persisted.

```mermaid
flowchart LR
    U["User"] --> B["Browser (Arabic RTL UI)"]
    B -->|"POST JSON + CSRF"| F["Flask app (guards, CSP, no-store)"]
    F --> A["analyzer (sanitized allowlist)"]
    A --> P["pattern_detector"]
    A --> E["entropy"]
    A --> T["attack_estimator"]
    A --> Y["policy_checker"]
    F --> G["generator (secrets)"]
    F --> R["report_builder"]
    F -.->|"explicit, prefix only"| H["Have I Been Pwned (external)"]
```

Full set (system architecture, use-case, DFD level 0/1, analysis flowchart,
breach-check sequence, generation flowchart, security/privacy boundaries) with
editable Mermaid sources and SVG/PNG exports: **[docs/DIAGRAMS.md](docs/DIAGRAMS.md)**
and [docs/diagrams/](docs/diagrams/). See also [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Supported Python version
Developed and verified on **Python 3.13**. Python **3.10+** is expected to work
(the code uses `X | None` type hints and the standard library only beyond the
pinned dependencies).

## Installation

### Windows (PowerShell)
```powershell
cd C:\POS-Research\Password-Security-Analyzer
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt           # runtime only
# For development/testing:
pip install -r requirements-dev.txt
Copy-Item .env.example .env                # optional; edit as needed
```
If PowerShell blocks activation, allow it for the current user:
```powershell
Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned
```

### macOS / Linux
```bash
cd /path/to/Password-Security-Analyzer
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
pip install -r requirements-dev.txt        # for tests
cp .env.example .env                        # optional
```

## Running the application
```bash
# from the project root, venv active
python run.py
```
Then open <http://127.0.0.1:5000/>. The dev server binds to **localhost only**
and **Flask debug mode is OFF** by default. Override host/port with env vars:
```bash
# PowerShell
$env:PORT=5055; python run.py
# bash
PORT=5055 python run.py
```

## Running the tests
```bash
python -m pytest            # 137 tests
python -m pytest -v         # verbose
```
All tests use **synthetic passwords only**. The breach-check tests mock the HIBP
API with the `responses` library — **no real network calls** are made.

## Running the evaluation
```bash
python -m evaluation.evaluate
# or
python evaluation/evaluate.py
```
This runs the analyzer over the synthetic dataset (`evaluation/dataset.py`) and
writes:
- `evaluation/output/evaluation_results.csv`
- `evaluation/output/evaluation_summary.json`

and prints a results table plus per-category expectations. The evaluation is
fully **offline and reproducible** (fixed synthetic inputs). See
[docs/METHODOLOGY.md](docs/METHODOLOGY.md) for how to interpret it and why
estimator output is not ground truth.

## Offline behavior
The **core application is fully functional without internet access**: strength
assessment, pattern detection, entropy/guessability, attack estimates, policy
evaluation, generation, reporting, and the evaluation harness all run locally.
Only the **optional** breach check contacts an external service.

## Breach-check behavior
- Disabled until the user **explicitly** clicks "run breach check" (the API also
  requires `confirm: true`).
- The server computes `SHA-1(password)` in UTF-8, uppercases it, and sends only
  the **first 5 hex characters** to `https://api.pwnedpasswords.com/range/{prefix}`
  with `Add-Padding: true` and a descriptive `User-Agent`. TLS certificate
  verification is enforced; connect/read timeouts and a single retry are applied.
- The server compares suffixes locally and returns only a **safe status +
  occurrence count**. Padding entries (`:0`) are discarded.
- Statuses: *not checked*, *found*, *not found*, *unavailable*. **"Not found"
  never means "safe" or "never breached."**
- SHA-1 is used **only** for the lookup protocol; it is **not** recommended for
  password storage.
- Only range responses are cached (bounded, in-memory, 5-minute TTL by default);
  per-password results are never persisted.
- See [docs/BREACH_CHECK.md](docs/BREACH_CHECK.md).

## Privacy model
- The password is sent **only** in the JSON body of `POST` requests — never in a
  URL/query string, GET request, analytics, browser storage, logs, or
  error-reporting.
- Core analysis runs on the Flask server. Served from `localhost`, analysis stays
  on your machine; if deployed remotely, the server receives the password. The UI
  states this explicitly and does **not** claim all analysis happens in the
  browser.
- API responses are built from an explicit **allowlist**; the raw zxcvbn object
  (which contains the password and matched tokens) is consumed server-side and
  discarded. Passwords, matched fragments, hashes, and hash prefixes/suffixes are
  never echoed or logged.
- Passwords are **not** stored in files, databases, sessions, cookies,
  localStorage/sessionStorage, or exported reports.
- We do **not** claim guaranteed memory erasure in Python or JavaScript; password
  handling is scoped to the request/UI operation and references are dropped
  promptly.
- See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Public deployment
The Flask development server is **not** a production server. For public
deployment:
- Terminate **HTTPS** at a reverse proxy (e.g. nginx/Caddy) and run the app under
  a production WSGI server (e.g. `gunicorn` or `waitress`).
- Set a strong `SECRET_KEY` from the environment (never commit it).
- Add `werkzeug.middleware.proxy_fix.ProxyFix` so client IPs (used by the rate
  limiter) are accurate behind the proxy.
- Keep `DEBUG` off, keep the strict CSP, and consider a shared rate-limit store
  (the bundled limiter is per-process/in-memory).
- Remember: when deployed remotely, the **server receives submitted passwords**.
  Communicate this to users.

## Known limitations
- Estimates are **educational approximations**, not guarantees.
- The bundled common-password and passphrase word lists are **small
  demonstration lists**, not comprehensive corpora.
- No **multilingual/Arabic dictionary coverage** is claimed (not implemented or
  evaluated as such).
- No **measured accuracy percentage** is claimed; there is no labelled
  ground-truth dataset. Agreement with zxcvbn is an integration check only.
- The calibrated estimator analyzes the **complete** password only up to a
  benchmarked limit (`ANALYSIS_MAX_LEN = 128`, chosen because zxcvbn scoring is
  ~O(n²); see docs/METHODOLOGY.md). Beyond that, calibrated guessability is
  reported as **unavailable** rather than estimated on a prefix — prefix timing
  is not valid timing for the complete password, and for a pattern-aware
  estimator a prefix is not a guaranteed lower bound. Length, full-input pattern
  detection, the entropy upper bound, and policy still cover the whole input.
- The in-memory rate limiter and range cache are per-process.

## Troubleshooting
| Symptom | Fix |
|---|---|
| `pip install` fails on `zxcvbn` | Ensure Python 3.10+; upgrade pip (`python -m pip install --upgrade pip`). |
| PowerShell won't activate the venv | `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`. |
| API returns `403 csrf_failed` | Load a page first (it sets the CSRF cookie); the bundled UI handles this automatically. For API testing set `CSRF_ENABLED=false` in a dev `.env`. |
| API returns `429 rate_limited` | You hit the per-process limit; wait, or raise `RATE_LIMIT_MAX_REQUESTS`. |
| Breach check shows "unavailable" | No internet / HIBP unreachable. Core analysis still works offline. |
| Port 5000 in use | `PORT=5055 python run.py`. |

## Project structure
```
Password-Security-Analyzer/
  app/
    __init__.py            # app factory, security headers, CSP, CSRF, rate limit
    config.py              # centralized configuration
    routes/
      web.py               # server-rendered pages
      api.py               # JSON API endpoints
    services/
      analyzer.py          # orchestration + sanitized result (allowlist)
      pattern_detector.py  # safe pattern/dictionary findings
      entropy.py           # theoretical entropy vs. guesswork
      attack_estimator.py  # educational cracking-time estimates
      policy_checker.py    # configurable policy evaluation
      breach_checker.py    # HIBP k-anonymity breach check
      generator.py         # secrets-based password/passphrase generation
      report_builder.py    # sanitized report assembly
    templates/             # base.html, index.html, methodology.html (Arabic RTL)
    static/css/styles.css  # light professional dashboard theme (RTL-first)
    static/js/app.js       # vanilla JS controller
    data/
      common_passwords_sample.txt
      passphrase_words.txt
  tests/                   # pytest suite (synthetic inputs; HIBP mocked)
  evaluation/              # reproducible evaluation harness + dataset + output/
  docs/                    # architecture, threat model, API, methodology, policy
  requirements.txt
  requirements-dev.txt
  .env.example
  .gitignore
  README.md
  run.py
```

## Documentation
| Document | Topic |
|---|---|
| [docs/INSTALLATION.md](docs/INSTALLATION.md) | Install & run (Windows verified; Linux/macOS expected) |
| [docs/USER_GUIDE.md](docs/USER_GUIDE.md) | Step-by-step usage (with screenshots) |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Application architecture |
| [docs/ALGORITHMS.md](docs/ALGORITHMS.md) | Equations & implementations |
| [docs/METHODOLOGY.md](docs/METHODOLOGY.md) | Interpretation & assumptions |
| [docs/API.md](docs/API.md) | JSON API reference |
| [docs/SECURITY.md](docs/SECURITY.md) | Implemented security controls |
| [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) | Threat model & residual risk |
| [docs/PRIVACY.md](docs/PRIVACY.md) | Privacy model & data flows |
| [docs/POLICY.md](docs/POLICY.md) | Policy presets |
| [docs/BREACH_CHECK.md](docs/BREACH_CHECK.md) | HIBP k-anonymity protocol |
| [docs/DICTIONARY.md](docs/DICTIONARY.md) | Word lists & dependency licenses |
| [docs/TESTING.md](docs/TESTING.md) | Test suite & verified results |
| [docs/EVALUATION.md](docs/EVALUATION.md) | Evaluation harness & results |
| [docs/DIAGRAMS.md](docs/DIAGRAMS.md) | All technical diagrams |
| [docs/ACADEMIC_OVERVIEW.md](docs/ACADEMIC_OVERVIEW.md) | Graduation-project framing |

In-app Arabic methodology page: `/methodology`.

## Academic context
This application was developed as a **Cybersecurity Technology Engineering
graduation project**. The academic research title is **"Password Security
Analysis and Assessment."** It integrates and reports around established methods
(zxcvbn, the Pwned Passwords k-anonymity protocol, the `secrets` CSPRNG); it does
**not** claim a new scientific algorithm or a measured accuracy improvement. See
[docs/ACADEMIC_OVERVIEW.md](docs/ACADEMIC_OVERVIEW.md). (No university,
supervisor, or student names are included here — add those in your own report.)

## References consulted
The following were actually consulted during implementation (December 2026):
- **zxcvbn** — Wheeler, D. L. (2016), *"zxcvbn: Low-Budget Password Strength
  Estimation"*, USENIX Security; and the Python port's package API on PyPI
  (import/return shape verified at runtime).
- **Have I Been Pwned — Pwned Passwords range API**: the k-anonymity model and
  `Add-Padding` behavior (Cloudflare's "Pwned Passwords Padding" write-up and
  Troy Hunt's padding post; official docs at `haveibeenpwned.com/API/v3`). The
  exact request/response shape was re-verified before implementation.
- **Flask** official documentation (application factory, blueprints, config).
- General password-guidance themes (length over forced composition) informed the
  policy presets; see [docs/POLICY.md](docs/POLICY.md), which explicitly declines
  to assert certified compliance with any named standard/version.

Dependency and word-list licenses are documented in
[docs/DICTIONARY.md](docs/DICTIONARY.md).

## License
**Educational project.** No separate open-source license file is included yet;
all rights are reserved by the author unless a `LICENSE` file is added later.
Bundled demonstration word lists are released into the public domain for use with
this project (see each data file's header). Third-party dependencies retain their
own licenses (see [docs/DICTIONARY.md](docs/DICTIONARY.md)).

## Disclaimer
This application is intended for **educational and defensive** password-security
assessment. **It does not guarantee password security.** All strength,
guessability, and cracking-time figures are model-based estimates with explicitly
stated assumptions and limitations. The tool is **not** an authentication system:
it stores, verifies, and manages no credentials, and performs **no** attacks
against any service, account, or user. Use only synthetic/demonstration passwords
— never a password you actually use.
