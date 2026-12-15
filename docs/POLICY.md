# Password policy presets

Policy compliance is **independent of strength**. Passing a policy does not prove
a password resists guessing; composition rules can still permit predictable
passwords (`Password1!`), and a long passphrase can be strong without using every
character class. Changing the policy preset in the UI never changes the
independent guessability estimate — only the policy verdict.

## Presets

### `length_focused` (modern)
| Check | Setting |
|---|---|
| Minimum length | 12 |
| Maximum length | 1024 |
| Uppercase required | no |
| Lowercase required | no |
| Digit required | no |
| Symbol required | no |
| Reject common password | yes |
| Whitespace allowed | yes |

Rationale: emphasises length and rejects known-common passwords rather than
forcing composition. This reflects the widely-taught idea that **length and
unpredictability matter more than forced character-class mixing**.

### `legacy_composition`
| Check | Setting |
|---|---|
| Minimum length | 8 |
| Maximum length | 1024 |
| Uppercase required | yes |
| Lowercase required | yes |
| Digit required | yes |
| Symbol required | yes |
| Reject common password | yes |
| Whitespace allowed | no |

Rationale: the traditional "must contain upper+lower+digit+symbol" rule,
included for **comparison** so students can see how it accepts predictable
passwords (e.g. `Password1!`) while rejecting strong passphrases that lack a
required class.

### `custom`
Send `policy_preset: "custom"` with a `policy_custom` object overriding any of:
`min_length`, `max_length`, `require_upper`, `require_lower`, `require_digit`,
`require_symbol`, `reject_common`, `allow_whitespace`.

Overrides are **merged onto the length-focused defaults** (`min_length` 12,
`max_length` 1024, no composition required, reject common, whitespace allowed),
so an omitted key keeps that default value. A missing or empty `policy_custom`
therefore resolves to exactly the length-focused defaults. The **effective**
(merged) policy is validated before use: `min_length` and `max_length` must each
be an integer in `1..4096`, and `min_length <= max_length` must hold on the
merged result. This catches conflicts with inherited defaults — e.g. supplying
only `max_length: 5` is rejected (`422 invalid_options`) because the inherited
`min_length` is 12, which no password could satisfy. The configuration is never
silently rewritten to resolve such a conflict.

## Standards disclaimer
These presets are **inspired by** general, widely-taught guidance. They are
**not** claimed to be compliant with any specific named standard or version. We
deliberately do **not** label any preset "NIST compliant" (or similar): doing so
responsibly would require citing the exact current publication and mapping each
implemented check to its requirements, which is outside this implementation's
scope. The length-focused preset merely *echoes the direction* of modern
guidance (favor length, screen against known-breached/common passwords, avoid
mandatory periodic composition churn); treat that as pedagogical framing, not a
compliance claim.
