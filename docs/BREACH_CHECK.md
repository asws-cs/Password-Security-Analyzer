# Breach-check protocol (Have I Been Pwned — Pwned Passwords)

## Protocol
1. The user **explicitly** requests the check (UI button; API requires
   `confirm: true`). It is never automatic and is separate from ordinary
   analysis.
2. The **server** computes `SHA-1(password)` over the UTF-8 encoding.
3. The digest is uppercased hex and split into a **5-char prefix** and a
   **35-char suffix**.
4. Only the prefix is sent:
   `GET https://api.pwnedpasswords.com/range/{prefix}`
   with headers:
   - `User-Agent: <descriptive>` (required by the API)
   - `Add-Padding: true` (pads the response to hide its size)
   - `Accept: text/plain`
   TLS certificate verification is enforced; connect/read timeouts apply; at most
   one retry on transient network errors.
5. The response is a list of `SUFFIX:COUNT` lines. Entries with **count 0**
   (padding) are discarded. The server compares the remaining suffixes to our
   suffix **locally**.
6. The API returns only a **safe status + occurrence count**.

## Why SHA-1?
SHA-1 is used **only** because the Pwned Passwords lookup protocol is defined in
terms of SHA-1. SHA-1 is **not** recommended for password storage (use a slow,
salted KDF such as argon2/bcrypt/scrypt instead).

## Statuses
| Status | Meaning |
|---|---|
| `not_checked` | No check performed (default). |
| `found` | The password appears in the dataset (with occurrence count). Do not use it. |
| `not_found` | Not in **this** corpus. **Not** proof it is safe or was never breached. |
| `unavailable` | The service could not be reached; offline analysis is unaffected. |

## Privacy
k-anonymity means the service receives a hash prefix (1 of 2^20 = 1,048,576
buckets) plus normal request metadata (IP, TLS, User-Agent). This greatly
reduces exposure but is **not zero disclosure**. The full password and full hash
never leave the server. The prefix/suffix never appear in UI output, reports, or
logs.

## Caching
Only **range responses** are cached, keyed by prefix, in a bounded in-memory
cache (default 256 entries, 300 s TTL). No per-password result is persisted.

## Offline
The core application works fully without internet. If the breach service is
unreachable, the UI reports `unavailable` and all other analysis continues.

## Error handling
Timeouts, DNS/TLS failures, non-200 responses, and malformed bodies are all
mapped to a safe `unavailable` (or parsed defensively) without leaking details
to logs. See `tests/test_breach.py` for the mocked coverage of match / no-match
/ padding / timeout / service error / malformed / prefix-only construction /
caching.
