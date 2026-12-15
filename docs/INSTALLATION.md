# Installation and execution

This guide covers installing and running the Password Security Analyzer locally.
It was **verified on Windows 11 with Python 3.13.2** (the development
environment). Linux/macOS commands are provided and are expected to work
(standard-library + the three pinned dependencies), but were not exercised in
this environment — they are marked as such.

## Requirements

| Item | Detail |
|---|---|
| Python | **3.13** verified; **3.10+** expected (code uses `X \| None` hints and `hashlib(..., usedforsecurity=False)`) |
| OS | Windows 11 verified; Linux/macOS expected |
| Network | **Not required** for core analysis. Only the optional breach check contacts the internet. |
| Disk | A few MB plus the virtual environment |

Runtime dependencies (`requirements.txt`, pinned):

- `Flask==3.1.3`
- `requests==2.34.2`
- `zxcvbn==4.5.0`

Development/test dependencies (`requirements-dev.txt`): `pytest==9.2.0`,
`responses==0.26.3` (and everything in `requirements.txt`).

## Windows — PowerShell (verified)

```powershell
cd C:\POS-Research\Password-Security-Analyzer
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt            # runtime only
pip install -r requirements-dev.txt        # add tests (optional)
Copy-Item .env.example .env                 # optional; all defaults are safe
python run.py
```

If PowerShell blocks the activation script:

```powershell
Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned
```

You can also run without activating the environment:

```powershell
.\.venv\Scripts\python.exe run.py
```

## Windows — Command Prompt (expected)

```bat
cd C:\POS-Research\Password-Security-Analyzer
python -m venv .venv
.\.venv\Scripts\activate.bat
python -m pip install --upgrade pip
pip install -r requirements.txt
copy .env.example .env
python run.py
```

## Linux / macOS (expected, not exercised here)

```bash
cd /path/to/Password-Security-Analyzer
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
pip install -r requirements-dev.txt         # optional
cp .env.example .env                          # optional
python run.py
```

## Accessing the application

After `python run.py`, open:

```
http://127.0.0.1:5000/
```

The development server **binds to `127.0.0.1` only** and **Flask debug mode is
OFF** by default.

### Changing host/port

```powershell
$env:PORT = "5057"; python run.py      # PowerShell
```
```bash
PORT=5057 python run.py                 # bash
```

## Stopping the application

Press `Ctrl+C` in the terminal running `run.py`.

## Configuration

Configuration is environment-driven (`app/config.py`). Copy `.env.example` to
`.env` to change defaults; **every value in `.env.example` is a safe
placeholder — no real secret is distributed.** Common settings:

| Variable | Default | Purpose |
|---|---|---|
| `FLASK_CONFIG` | `development` | `development` \| `testing` \| `production` |
| `SECRET_KEY` | *(random at startup)* | Set a long random value for any deployment |
| `HIBP_ENABLED` | `true` | Enable the optional breach check |
| `CSRF_ENABLED` | `true` | Double-submit CSRF guard for the JSON API |
| `RATE_LIMIT_ENABLED` | `true` | Per-process sliding-window rate limit |
| `MAX_PASSWORD_CODEPOINTS` | `1024` | Resource-protection ceiling on input length |
| `PORT` / `HOST` | `5000` / `127.0.0.1` | Dev-server bind |

Generate a production secret key:

```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

## Internet and the breach check

The core application is **fully offline**. The breach check is optional, runs
**only** on an explicit request, and sends a **5-character SHA-1 prefix** to
`https://api.pwnedpasswords.com/range/{prefix}` (k-anonymity). If the service is
unreachable, the UI reports `unavailable` and everything else keeps working.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `pip install` fails on `zxcvbn` | Ensure Python 3.10+; `python -m pip install --upgrade pip`. |
| PowerShell won't activate the venv | `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`. |
| Port 5000 already in use | `PORT=5057 python run.py`. |
| API returns `403 csrf_failed` | Load a page first (it sets the CSRF cookie); the bundled UI handles this automatically. For scripted API testing use the `testing` config or `CSRF_ENABLED=false`. |
| API returns `429 rate_limited` | You hit the per-process limit; wait, or raise `RATE_LIMIT_MAX_REQUESTS`. |
| Breach check shows "unavailable" | No internet / HIBP unreachable. Core analysis is unaffected. |

## Production note

The Flask development server is **not** a production server. For public
deployment, run behind a WSGI server (gunicorn/waitress) and a TLS-terminating
reverse proxy, set a strong `SECRET_KEY`, add `ProxyFix`, and keep the strict
CSP. See the README "Public deployment" section. When deployed remotely, the
**server receives submitted passwords** — communicate this to users.
