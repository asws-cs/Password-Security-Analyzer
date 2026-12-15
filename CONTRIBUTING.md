# Contributing

Thank you for your interest in the Password Security Analyzer. This is an
**educational graduation project**; contributions that improve correctness,
clarity, documentation, accessibility, or test coverage are welcome.

## Ground rules

- **Never commit a real password, secret, API key, token, or `.env` file.** Use
  only synthetic/demonstration values. The analyzer and all tests use synthetic
  passwords only.
- **Preserve the honesty of the estimates.** Do not present theoretical entropy
  as guaranteed strength, do not fabricate a guess count when the estimator is
  unavailable, and do not label any policy as compliant with a named standard.
- **Keep the privacy boundaries intact.** No password, token, hash, prefix, or
  suffix may be logged or returned; responses are built from the allowlist in
  `services/analyzer.py` and the field-by-field reconstruction in
  `services/report_builder.py`.
- **No new runtime dependencies** without a clear justification; the runtime set
  is intentionally small (`Flask`, `requests`, `zxcvbn`).

## Development setup

```bash
python -m venv .venv
.\.venv\Scripts\Activate.ps1      # Windows PowerShell
# source .venv/bin/activate        # Linux/macOS
python -m pip install --upgrade pip
pip install -r requirements-dev.txt
```

## Before you open a pull request

```bash
python -m pytest            # all tests must pass (currently 137)
python -m evaluation.evaluate   # should run clean and write CSV/JSON
```

If you touch behaviour, **add or update tests**. The breach check must stay
mocked in tests (no live network calls). If you change a security control or a
sanitization path, update `docs/SECURITY.md` and `docs/THREAT_MODEL.md`
accordingly.

## Style

- Python: standard library + the pinned deps; type hints on important functions;
  small single-responsibility modules under `app/services/`.
- Frontend: vanilla JS, no build step, no CDNs/remote fonts; all dynamic text set
  via `textContent` (never `innerHTML`); keep the strict CSP working.
- Keep the Arabic (RTL) interface and the bilingual (EN/AR) labels in step.

## Reporting bugs / requesting features

Use the issue templates. For anything security-sensitive, follow
[`SECURITY.md`](SECURITY.md) instead of opening a public issue.
