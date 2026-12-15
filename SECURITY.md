# Security policy

This is an **educational graduation project** (Password Security Analysis and
Assessment). It is intended for defensive, educational password-security
assessment and is not an authentication system. Still, responsible reports are
welcome.

## Reporting a vulnerability

Please **do not** open a public issue for a security vulnerability.

Instead, use **GitHub's private vulnerability reporting** for this repository:
*Security → Report a vulnerability* (GitHub Security Advisories). Include:

- a description of the issue and its impact,
- steps to reproduce (using **synthetic** passwords only — never a real one),
- the affected file/endpoint if known.

You can expect an acknowledgement on a best-effort basis; this is a student
project without a formal SLA.

## Scope

In scope:
- Leakage of a password, generated secret, matched substring, or hash/prefix via
  any API response, report, or log.
- CSRF / same-origin / content-type bypasses on the JSON API.
- Breach-check handling that could disclose more than a 5-character hash prefix,
  or that reports a malformed response as `not_found`.
- Injection through the client-submitted `/api/report` path.

Out of scope (documented limitations, see [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md)):
- Non-guaranteed in-memory erasure of the password.
- k-anonymity residual disclosure (a hash prefix + request metadata reaches HIBP).
- Running the Flask **development** server in production (use a WSGI server + TLS).
- A compromised host or browser extension.

## Handling secrets

No real secret is distributed in this repository. `.env` is git-ignored;
`.env.example` contains only safe placeholders. If you ever believe a secret was
committed, report it privately as above and rotate the secret immediately.
