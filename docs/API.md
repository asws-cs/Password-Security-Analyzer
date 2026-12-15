# API reference

All endpoints are same-origin JSON. `POST` endpoints require:
- `Content-Type: application/json`
- an `X-CSRF-Token` header equal to the `csrf_token` cookie (set on page load),
  unless `CSRF_ENABLED=false` (as in the `testing` config).

## Response envelope
```json
// success
{ "ok": true, "data": { /* endpoint-specific */ } }
// failure
{ "ok": false, "error": "<code>", "message": "<human text>" }
```
Sensitive responses carry `Cache-Control: no-store`.

## Status codes
| Code | Meaning |
|---|---|
| 200 | Success |
| 400 | Malformed/invalid JSON body |
| 403 | CSRF failed / cross-origin blocked / breach disabled |
| 413 | Request body exceeds `MAX_CONTENT_LENGTH` |
| 415 | Wrong `Content-Type` |
| 422 | Invalid input (type, empty, too long, bad options, missing confirmation) |
| 429 | Rate limited |
| 502 | Breach service unavailable |

---

## `GET /`
The Arabic RTL analyzer UI. Sets the `csrf_token` cookie.

## `GET /methodology`
The Arabic methodology & limitations page.

## `POST /api/analyze`
Request:
```json
{
  "password": "Summer2026!",
  "policy_preset": "length_focused",        // optional
  "policy_custom": { "min_length": 10 },    // optional (with preset "custom")
  "attack_rates": { "offline_fast_hash": 5e10 }  // optional overrides
}
```
Response `data` (allowlisted — no password, tokens, or hashes):
```json
{
  "schema_version": "1.0",
  "estimator": "zxcvbn",                 // "zxcvbn" | "unavailable"
  "guessability_available": true,
  "password_length": 11,
  "strength": {
    "available": true,                   // false => score/guesses are null
    "score": 2, "label_en": "Moderate", "label_ar": "متوسطة",
    "display_score_100": 54, "guesses_log10": 7.44,
    "guesses_display": "~ 10^7.4",
    "analyzed_length": 11,               // chars fed to the estimator (0 if unavailable)
    "availability_reason": "full",       // "full" | "estimator_missing" | "input_too_long"
    "estimation_scope_en": "…", "estimation_scope_ar": "…",
    "availability_note_en": null, "availability_note_ar": null,
    "display_mapping_note_en": "…", "display_mapping_note_ar": "…"
  },
  "patterns": [
    { "category": "dictionary", "title_en": "Dictionary word", "title_ar": "…",
      "detail_en": "…", "detail_ar": "…", "span_length": 6, "source": "zxcvbn" }
  ],
  "entropy": {
    "theoretical_upper_bound_bits": 72.27, "theoretical_pool_size": 72,
    "theoretical_is_upper_bound": true, "theoretical_assumptions": ["…"],
    "guesswork_bits": 24.72, "guesswork_note_en": "…", "guesswork_note_ar": "…",
    "brute_force_space": { "full_space_log10": 18.55, "expected_guesses_log10": 18.25, "…": "…" }
  },
  "attack_scenarios": [
    { "key": "offline_fast_hash", "label_en": "…", "label_ar": "…",
      "guesses_per_second": 1e11, "rate_source": "illustrative_default",
      "time_seconds_log10": null, "human_en": "less than a second",
      "human_ar": "أقل من ثانية", "explanation_en": "…", "explanation_ar": "…" }
  ],
  "attack_available": true,              // false when guessability is unavailable
  "attack_unavailable_note_en": null, "attack_unavailable_note_ar": null,
  "attack_assumptions_en": "…", "attack_assumptions_ar": "…",
  "policy": { "preset": "…", "compliant": false, "checks": [ … ], "note_en": "…", "note_ar": "…" },
  "suggestions": [ { "code": "length", "text_en": "…", "text_ar": "…" } ],
  "breach": { "status": "not_checked", "count": 0, "message_en": "…", "message_ar": "…" }
}
```

When `strength.available` is `false` (zxcvbn unavailable, or input longer than
the benchmarked `ANALYSIS_MAX_LEN = 128`), `score`, `display_score_100`,
`guesses_log10`, and `entropy.guesswork_bits` are `null`, `attack_scenarios` is
`[]`, and `attack_unavailable_note_*`/`strength.availability_note_*` explain why.
No number is fabricated from the character count, and no prefix timing is shown.

### Option validation
`policy_preset` must be one of `length_focused`, `legacy_composition`, `custom`.
`policy_custom` accepts only the documented keys (`min_length`, `max_length` as
integers in `1..4096`; the `require_*`, `reject_common`, `allow_whitespace` flags
as booleans). The **effective** policy (the overrides merged with the base
defaults) is validated with the same resolver the analyzer uses, so an override
cannot create an unsatisfiable policy by conflicting with an *inherited* default:
`min_length <= max_length` is enforced on the merged result (e.g. a custom
`max_length: 5` is rejected because the inherited `min_length` is 12). A missing
or empty `policy_custom` with `policy_preset: "custom"` resolves to the
length-focused defaults (`min_length` 12, `max_length` 1024). `attack_rates`
keys must be known scenario names and values finite positive numbers within
`[1e-6, 1e18]`. Any violation returns `422 invalid_options` (never a 500 — an
out-of-range huge integer, `Infinity`, `NaN`, a boolean, or a non-string enum
value is rejected safely, not crashed on), and a nonsensical rate can no longer
yield an "instant" estimate. The same validation applies to the password-based
`/api/report`.

## `POST /api/breach-check`
Request (confirmation is mandatory):
```json
{ "password": "Summer2026!", "confirm": true }
```
Response `data`:
```json
{ "status": "found", "count": 150, "message_en": "…", "message_ar": "…" }
```
`status` ∈ `found` | `not_found` | `unavailable` | `not_checked`. Only the status
and count are returned — never the hash, prefix, or suffix.

## `POST /api/generate/password`
Request:
```json
{ "length": 16, "use_lower": true, "use_upper": true, "use_digits": true,
  "use_symbols": true, "exclude_ambiguous": false,
  "require_each_selected_class": true }
```
Response `data`:
```json
{ "value": "…", "length": 16, "alphabet_size": 86, "entropy_bits": 102.59,
  "entropy_note_en": "…", "entropy_note_ar": "…" }
```
`value` is returned to the UI only; it is never logged or persisted.

## `POST /api/generate/passphrase`
Request:
```json
{ "word_count": 5, "separator": "-", "capitalize": false }
```
Response `data`:
```json
{ "value": "…", "word_count": 5, "separator": "-", "eligible_words": 2600,
  "entropy_bits": 56.72, "entropy_note_en": "…", "entropy_note_ar": "…",
  "is_demo_list": true }
```

## `POST /api/report`
Build a sanitized report. Either pass a prior analysis result or a password:
```json
{ "analysis": { "schema_version": "1.0", "…": "…" } }
// or
{ "password": "Summer2026!", "policy_preset": "length_focused" }
```
The report is **reconstructed field by field** against an explicit schema with
nested field allowlists and type/enum validation. Only validated numbers,
booleans, and enumerated codes are copied from the input; every label, message,
and note is regenerated from server-side data (keyed by score, pattern category,
policy-check key, suggestion code, scenario key, or breach status); unknown
fields are dropped at every nesting level. **No free-text value from the input is
echoed** — so an injected field such as `strength.password` or `breach.hash` is
simply never read. This does not claim to *prove* that arbitrary text is free of
secrets; it never copies such text in the first place. A malformed top-level
scalar returns `422 invalid_options`.

A **client-submitted** `analysis` is not authenticated evidence that a server
analysis produced those values; `report_meta.source` is `client_submitted` (vs
`server_analysis` when a password is re-analyzed), and `report_meta` carries an
`authenticity_note_*` and a `sanitization_note_*` stating exactly this. Reports
never contain the password, generated secrets, matched substrings, or hashes.
