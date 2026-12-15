# Algorithms and mathematics

This document describes the **actual** computations performed by the application,
with the equations and the assumptions behind them. It complements
[METHODOLOGY.md](METHODOLOGY.md) (which focuses on interpretation and evaluation)
by stating the formulas and where they are implemented.

> This project **integrates** established algorithms (notably zxcvbn and the
> Pwned Passwords k-anonymity protocol) and adds careful, honest reporting around
> them. It does **not** claim a new scientific strength-estimation algorithm or a
> measured accuracy improvement.

---

## 1. Character-class analysis
*Implemented in `app/services/entropy.py` (`_codepoint_classes`) and
`policy_checker.py` (`_classes`).*

Each Unicode code point is classified into `lower`, `upper`, `digit`, `symbol`,
or `unicode_other` (non-ASCII such as Arabic or emoji). Letters without case
(e.g. Arabic) count as lower-equivalent for policy purposes. This drives both
the theoretical pool size and the policy composition checks. Character diversity
is **never** treated as proof of randomness.

## 2. Theoretical (upper-bound) entropy
*Implemented in `entropy.py` (`theoretical_entropy`).*

$$H = L \cdot \log_2(R)$$

- `L` = number of Unicode code points in the password.
- `R` = inferred alphabet size = the sum of the sizes of the character classes
  present (lower 26, upper 26, digits 10, symbols 33, other Unicode +100).

**Assumption (stated in every result):** this equation is valid as *generation
entropy* only if each character was chosen **uniformly and independently** from
`R`. For an arbitrary typed password the generation process is unknown, so `H`
is reported strictly as a **naive theoretical upper bound** — real user
passwords are far from uniform, so true guessability is usually much lower. If
`L = 0` or `R ≤ 1`, `H = 0`.

## 3. Pattern-aware strength estimation (guessability)
*Implemented in `analyzer.py` (`_run_estimator`) wrapping the `zxcvbn` library;
translated to safe findings in `pattern_detector.py`.*

[zxcvbn](https://github.com/dropbox/zxcvbn) is a **pattern-aware ordered-guessing
estimator**. It decomposes a password into matches (dictionary words, sequences,
repeats, keyboard walks, dates, l33t substitutions) and estimates the number of
guesses an optimal ordered attack makes before arriving at it. The application
surfaces:

- `score` ∈ {0,1,2,3,4} and a textual label;
- `guesses_log10` = base-10 log of the estimated guesses;
- `display_score_100`: a **presentation mapping** for the UI meter, *banded by
  the score* so it can never contradict the label. It is **not** an independently
  calibrated probability.

### Estimated guesswork (bits)
*Implemented in `entropy.py` (`guesswork_bits`, `bits_from_log10`).*

$$B = \log_2(G)$$

where `G` is the estimator's ordered guess count. Reported as an estimate of
resistance to **ordered guessing** — explicitly **not** Shannon entropy computed
from an observed distribution.

### When guessability is unavailable
The score and guess count come **only** from zxcvbn; they are never fabricated
from the character count. Two cases set `strength.available = false`,
`score = null`, `estimator = "unavailable"`, and omit the attack-time table:

1. **`estimator_missing`** — the `zxcvbn` library cannot be imported.
2. **`input_too_long`** — the input exceeds the benchmarked limit
   `ANALYSIS_MAX_LEN = 128`. zxcvbn's scoring cost grows roughly quadratically
   with length (measured worst case ≈0.25 s at 128 chars, multiple seconds past
   512). The complete password is analyzed up to 128 characters; beyond that a
   prefix is deliberately **not** scored, because for a pattern-aware estimator a
   prefix is not a valid lower bound and prefix timing is not valid timing for
   the whole password.

In both cases the independent checks — length, **full-input** pattern detection,
the theoretical entropy upper bound, and policy — still run.

## 4. Estimated guessing time
*Implemented in `attack_estimator.py` (`estimate_times`, `humanize_seconds`).*

$$T = \frac{G}{S}$$

- `G` = ordered guess count (from zxcvbn).
- `S` = guesses per second for a scenario.

This is a **mathematical educational estimator**; it performs **no attacks**.
Four illustrative scenarios (default rates):

| Scenario | Default `S` | Represents |
|---|---|---|
| Online, rate-limited | ~100 / hour | login form with lockout/throttling |
| Online, no throttling | 10 / s | weakly protected service |
| Offline, slow hash | 1e4 / s | bcrypt/argon2 with a high work factor |
| Offline, fast hash | 1e11 / s | unsalted MD5/SHA-1 on a large GPU/ASIC rig |

Rates may be overridden per scenario via `attack_rates` (validated to a finite
positive number in `[1e-6, 1e18]`); overridden rows are flagged
`user_configured` and the explanation stops asserting the default. Durations are
rendered with sensible upper bounds (e.g. "trillions of years") rather than
misleadingly precise huge numbers. Real rates depend on the hash algorithm, work
factor, hardware, parallelism, rate limiting, MFA, and attacker strategy — **no
fixed rate represents every system.**

### Naive brute-force bound
*Implemented in `attack_estimator.py` (`brute_force_space`).*

The full search space `R^L` is reported via its log10, alongside the **expected
(half)** value `0.5 · R^L` — reported *separately* rather than silently halving
every estimate. This is distinct from the pattern-aware ordered guess count used
for the time estimates.

## 5. Password policy evaluation
*Implemented in `policy_checker.py` (`resolve_policy`, `evaluate_policy`).*

A resolved policy is a set of checks: `min_length`, optional `max_length`,
`require_upper/lower/digit/symbol`, `no_whitespace`, and `not_common` (against
the bundled demonstration list, NFC-normalised, case-insensitive). The result is
`compliant = all required checks pass`. For a **custom** policy, overrides are
merged onto the length-focused defaults and the **effective** merged policy is
validated (`1 ≤ min_length ≤ max_length ≤ 4096`) so an override cannot create an
unsatisfiable policy by conflicting with an inherited default. **Policy
compliance is independent of strength** — passing a composition policy does not
prove resistance to guessing.

## 6. Breach checking (k-anonymity)
*Implemented in `breach_checker.py` (`check`, `_fetch_range`, `_parse_range`).*

1. `digest = SHA1(utf8(password))`, uppercased hex. SHA-1 is used **only**
   because the Pwned Passwords protocol requires it (`usedforsecurity=False`); it
   is never used for storage.
2. Split into a **5-char prefix** and **35-char suffix**.
3. `GET https://api.pwnedpasswords.com/range/{prefix}` with `Add-Padding: true`,
   a descriptive `User-Agent`, enforced TLS verification, bounded timeouts, and
   at most one retry.
4. Parse `SUFFIX:COUNT` lines (bounded size/line count); discard `:0` padding.
   A malformed body is **not cached** and maps to `unavailable` (never
   `not_found`).
5. Compare our suffix locally; return only a safe status + occurrence count.

k-anonymity: the service receives a prefix (1 of `2^20 = 1,048,576` buckets) plus
normal request metadata. This greatly reduces exposure but is **not** zero
disclosure.

## 7. Secure password generation
*Implemented in `generator.py` (`generate_password`).*

Uses `secrets.choice` over the selected alphabet (the `random` module is never
used). With "require each selected class", **rejection sampling** draws a
candidate and retries until every required class appears — preserving a uniform
distribution over valid outputs (unlike "force one of each then shuffle", which
biases the distribution). Entropy:

- Without class constraints: `H = L · log2(R)`.
- With class constraints: `H = log2(V)`, where `V` is the exact number of valid
  length-`L` strings over `R` symbols containing ≥1 character from each required
  class, computed by **inclusion–exclusion** over the disjoint classes:

$$V = \sum_{S \subseteq C} (-1)^{|S|} \left(R - \sum_{i \in S} r_i\right)^{L}$$

This is slightly below the unconstrained `L · log2(R)`; the reduction is tiny for
realistic lengths.

## 8. Passphrase generation
*Implemented in `generator.py` (`generate_passphrase`).*

`word_count` words chosen with `secrets.choice` from the eligible word list,
joined by a separator. Entropy:

$$H = \text{word\_count} \cdot \log_2(N)$$

where `N` is the number of eligible words in the bundled list. The list is a
**small demonstration list** (flagged `is_demo_list: true`); entropy always
reflects the real list size, so swapping in a larger list (e.g. the EFF Large
Wordlist) raises bits/word automatically.
