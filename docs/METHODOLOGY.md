# Methodology, entropy assumptions, and evaluation

## 1. Strength estimation
The primary estimator is **zxcvbn** (Python port). It is a *pattern-aware
ordered-guessing* estimator: it decomposes a password into matches (dictionary
words, sequences, repeats, keyboard walks, dates, l33t, etc.) and estimates the
number of guesses an optimal attacker makes before arriving at it.

We surface:
- `score` ∈ 0–4 and a textual label (Very weak … Very strong).
- `guesses_log10` (base-10 log of estimated guesses).
- `display_score_100`: a **presentation mapping** for the UI meter, *banded by
  the score* and interpolated within the band by `guesses_log10`. It is **not**
  an independently calibrated probability; banding by score guarantees it cannot
  contradict the textual label.

Character diversity is never treated as proof of randomness, and strength is
never increased mechanically for containing an uppercase letter, digit, or
symbol — the estimator accounts for how predictable such additions are
(`Password1!` remains weak/moderate).

**When calibrated guessability is unavailable.** The score and `guesses_log10`
are produced *only* by the calibrated estimator. We do **not** fabricate them
from the character count. In two cases the result sets `strength.available:
false`, `score: null`, `guesses_log10: null`, `estimator: "unavailable"`, and
omits the attack-time table (`attack_available: false`), while keeping the
independent checks — length, **full-input** pattern detection, the theoretical
entropy upper bound, and the policy check:

1. **zxcvbn missing** (`availability_reason: "estimator_missing"`): the library
   cannot be imported. Earlier builds used a heuristic that scored
   `"a"×200` as *Strong* (~10⁹⁹ guesses); that fabrication has been removed.
2. **Input longer than the benchmarked limit** (`availability_reason:
   "input_too_long"`).

**Long input and the benchmarked limit.** zxcvbn exposes a configurable
`max_length` (its default is 72). Its scoring cost grows roughly quadratically
with length, so we measured it rather than assuming. On the development machine,
worst-case pathological input (an alternating two-character repeat) took ~41 ms
at 72 characters, ~98 ms at 96, ~243 ms at 128, ~0.5 s at 160, and multiple
seconds past 512. We therefore analyze the **complete** password up to
`ANALYSIS_MAX_LEN = 128` (worst case ≈0.25 s), which comfortably covers realistic
passphrases, and we do **not** raise the limit to the 1024-character input
ceiling. Beyond 128 we report calibrated guessability as **unavailable** (case 2
above). We deliberately do **not** estimate on a 72/128-character prefix and call
it a "conservative lower bound": for a *pattern-aware* estimator that is not a
valid lower bound (e.g. a long prefix that looks random can be part of a whole
password that zxcvbn reduces to a cheap `repeat`), and prefix timing is not valid
timing for the complete password. The analyzed length is reported as
`strength.analyzed_length`, and the scope is stated in `strength.estimation_scope_*`.

## 2. Entropy vs. guessability
Two distinct concepts are deliberately kept separate.

### A. Theoretical random-generation entropy
`H = L · log2(R)` where `L` is the number of independently generated characters
and `R` is the alphabet size. This is only true **generation entropy** when the
process is known to be uniform and independent (e.g. our own generator). For an
**arbitrary typed password** we report `H` as a **naive theoretical upper
bound**, with the explicit assumptions listed in the result. It is an upper
bound because real passwords are far from uniformly random.

### B. Estimated guesswork
`guesswork_bits = log2(estimated_guesses)`. We label this as an estimate of
resistance to **ordered guessing**, not proven Shannon entropy.

We never confuse password entropy with password-*hashing* strength; the latter
is a property of the storage KDF (see attack scenarios).

Edge cases handled: empty input, very small values, extremely large estimates
(overflow-safe `log2`), Unicode, and long inputs.

## 3. Attack-scenario estimates
An educational calculator (no attacks are performed). For a given ordered-guess
count it reports time under four scenarios, each with its assumed
guesses/second, whether that rate is an *illustrative default* or
*user-configured*, and its limitations:

| Scenario | Default rate | Represents |
|---|---|---|
| Online, rate-limited | ~100 / hour | login form with lockout/throttling |
| Online, no throttling | 10 / s | weakly protected service |
| Offline, slow hash | 1e4 / s | bcrypt/argon2 with high work factor |
| Offline, fast hash | 1e11 / s | unsalted MD5/SHA-1 on a GPU/ASIC rig |

Real rates depend on the hash algorithm, work factor, hardware, parallelism,
rate limiting, MFA, and attacker strategy; no fixed rate represents every
system. We also distinguish:
- the **naive brute-force bound** `R^L` (full search space) and its **expected
  (half)** value, reported *separately* — we do **not** divide every estimate by
  two; and
- the estimator's **ordered guess count** (pattern-aware), which is what the
  scenario times use.

Durations are shown with sensible upper bounds (e.g. "trillions of years")
instead of misleadingly precise huge numbers.

## 4. Evaluation
`python -m evaluation.evaluate` runs the analyzer over a fixed synthetic dataset
(`evaluation/dataset.py`) spanning common passwords, sequences, repeats,
substitutions, word+year, long passphrases, random-like strings, and Unicode. It
writes `evaluation/output/evaluation_results.csv` and
`evaluation/output/evaluation_summary.json`.

**What it demonstrates.** That patterns measurably reduce estimated strength;
that mixed character classes do not rescue predictable passwords (`Password2026!`
stays moderate); that length drives passphrase strength; and that the pipeline
handles Unicode without error.

**Expected outcomes** are encoded per category (qualitative), not as exact-score
assertions for random-looking strings.

**Where estimates can mislead.** Example from the dataset: `l33th@x0r` scores
*Strong* because "leethaxor" is not common enough in zxcvbn's dictionaries for
its l33t reversal to fire — a reminder that estimator output is **not ground
truth**.

**What it is not.** If the app uses zxcvbn internally, agreement with zxcvbn is
an **integration check**, not independent proof of scientific accuracy. We do
**not** claim a measured accuracy percentage; that would require a defensible
labelled dataset and evaluation method we do not have here. Dictionary coverage
is limited to the bundled demonstration list plus zxcvbn's frequency lists;
multilingual/Arabic coverage is not claimed.
