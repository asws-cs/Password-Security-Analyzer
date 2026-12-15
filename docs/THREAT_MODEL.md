# Threat model

A concise threat model for an **educational** password-analysis tool. The goal
is to analyze passwords without creating new exposure, and to be honest about
residual risk.

## Assets
- The password/passphrase under analysis (most sensitive; transient).
- Generated passwords/passphrases (transient; held only in the UI).
- Integrity of the educational estimates shown to the user.

## Trust boundaries
- **Browser ⇄ Flask server.** The password crosses this boundary in the JSON
  body of a `POST`. Served from `localhost`, both sides are the user's machine;
  deployed remotely, the server is a separate trust domain that **receives the
  password**. This is stated plainly in the UI and README.
- **Flask server ⇄ Pwned Passwords API.** Only a 5-character SHA-1 hash prefix
  crosses this boundary, and only on explicit request.

## Attacker capabilities considered
| Attacker | Mitigation |
|---|---|
| Passive network observer (remote deploy) | HTTPS required for deployment; breach lookup sends only a hash prefix with response padding to hide size. |
| Cross-site request forgery | JSON-only content-type; same-origin `Origin`/`Referer` check comparing the **parsed scheme + netloc** (not a string prefix, so `localhost.evil.com` is rejected); double-submit CSRF token (`SameSite=Strict`, `HttpOnly` cookie + `X-CSRF-Token`) compared in constant time. The token is reused across ordinary page loads so navigation does not invalidate an open page. |
| Malicious client-submitted report | `POST /api/report` treats a submitted `analysis` as untrusted: the report is reconstructed field by field (type/enum validation, nested allowlists, unknown fields dropped, all text regenerated server-side), so injected fields (`strength.password`, `breach.hash`) and free text cannot pass through. The report is marked `client_submitted` and is not authenticated evidence of a server analysis. |
| Cross-site scripting | Strict CSP (`script-src 'self'`, no inline JS); all dynamic text set via `textContent`, never `innerHTML`; no untrusted HTML insertion. |
| Clickjacking | `X-Frame-Options: DENY`, CSP `frame-ancestors 'none'`. |
| MIME sniffing | `X-Content-Type-Options: nosniff`. |
| Referrer leakage | `Referrer-Policy: no-referrer`; password never placed in a URL. |
| Response caching of sensitive data | `Cache-Control: no-store` on API and page responses. |
| Resource exhaustion / abuse | `MAX_CONTENT_LENGTH`, password length cap, per-process sliding-window rate limit. |
| Information leakage via API | Allowlisted responses; raw estimator object (password + tokens) never serialized; no hashes/prefixes/suffixes returned. |
| Log-based leakage | Passwords, hashes, and lookup URLs/prefixes are never logged. |

## Explicitly out of scope / residual risk
- **Server-side memory.** We do not and cannot guarantee erasure of the password
  from Python (or JavaScript) memory. References are dropped promptly, but
  garbage-collection timing is not controllable.
- **k-anonymity is not zero disclosure.** The breach service learns a hash prefix
  (1 of 1,048,576 buckets) plus normal request metadata (IP, TLS, User-Agent).
- **Compromised client/host.** Malware or a hostile browser extension on the
  user's machine is out of scope.
- **Not an authentication system.** This tool analyzes passwords; it does not
  store, verify, or manage credentials, and performs no attacks against any
  external service, account, or user.

## Security configuration defaults
- Flask **debug mode OFF**; dev server bound to `127.0.0.1`.
- `SECRET_KEY` from environment (dev-only runtime fallback; never committed).
- No permissive CORS; no third-party scripts, fonts, or analytics.
