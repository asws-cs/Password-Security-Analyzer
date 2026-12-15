# Privacy model

This tool is designed to analyze passwords **without creating new exposure**, and
to be honest about what it cannot guarantee.

## Where the password goes

- The password is submitted **only** in the JSON body of a `POST` request —
  never in a URL, query string, `GET` request, analytics, browser storage, log,
  or error report.
- Core analysis runs on the **Flask server**. Served from `localhost`, that is
  your own machine and the password never leaves it. If the app is **deployed
  remotely**, the server receives the submitted password — the UI states this
  explicitly and does **not** claim all analysis happens in the browser.

## What is never stored

The password is **not** written to any file, database, session, cookie,
`localStorage`/`sessionStorage`, or exported report. There is **no database** in
this project. The only server-side state is a bounded in-memory cache of HIBP
**range responses** keyed by hash prefix (default 256 entries, 300 s TTL) —
it holds nothing password-specific.

## What leaves the machine (only the optional breach check)

| Data | When | To whom |
|---|---|---|
| 5-character SHA-1 prefix | Only on an explicit breach check | Have I Been Pwned range API |
| Normal request metadata (IP, TLS, User-Agent) | Same | Same |

**k-anonymity** means the service sees a prefix (1 of `2^20 = 1,048,576`
buckets), not your password or full hash. This greatly reduces exposure but is
**not zero disclosure**. The full password and full hash never leave the server;
the prefix/suffix never appear in UI output, reports, or logs.

## What the output can and cannot reveal

- Responses and reports contain **no** password, generated secret, matched
  substring, or hash (enforced by the allowlist in `analyzer.py` and the
  field-by-field reconstruction in `report_builder.py`).
- They **can** still reveal characteristics such as the password **length** and
  **strength label** — a downloaded or printed report is not sensitive-free in
  that sense, and the report metadata says so.

## Honest limitations (what we do NOT claim)

- **We do not guarantee memory erasure.** References to the password are dropped
  promptly in Python and the UI, but garbage-collection timing is not
  controllable, and we do not claim the value is scrubbed from memory.
- **We do not claim complete anonymity** for the breach check (see k-anonymity
  above).
- A **compromised host/browser** (malware, hostile extension) is out of scope.

## Logging

Passwords, hashes, and the HIBP lookup URL/prefix/suffix are **never** logged.
Network errors during the breach check are intentionally not logged with their
URLs/metadata.

See [THREAT_MODEL.md](THREAT_MODEL.md) and [SECURITY.md](SECURITY.md) for the
corresponding security controls.
