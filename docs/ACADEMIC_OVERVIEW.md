# Academic overview

This document frames the application as a **Cybersecurity Technology Engineering
graduation project**. It supports a research report but does not substitute for
it, and it intentionally includes **no personal, supervisor, or institutional
names** — add those in your own report where appropriate.

- **Academic title:** *Password Security Analysis and Assessment*
- **Artifact:** Password Security Analyzer (this repository)
- **Nature:** an educational web application that assesses password strength,
  entropy, guessability, policy compliance, and breach exposure, and generates
  secure passwords/passphrases.

> The project **integrates and reports around established methods** (zxcvbn, the
> Pwned Passwords k-anonymity protocol, the `secrets` CSPRNG). It does **not**
> claim a new scientific algorithm or a measured accuracy improvement over
> existing estimators.

## Research problem

Users and many systems still judge passwords by **surface composition** (does it
contain an uppercase letter, a digit, a symbol?). This conflates character
diversity with unpredictability and rewards predictable passwords such as
`Password1!` while penalising strong passphrases. There is also widespread
confusion between **theoretical entropy** (valid only for uniformly random
generation) and **estimated guessability** (resistance to a realistic ordered
attack), and between **policy compliance** and **actual strength**.

## Research objectives

1. Assess password strength with a **pattern-aware** estimator rather than naive
   composition rules.
2. Clearly **separate** theoretical entropy (`H = L·log2(R)`, an upper bound)
   from estimated guesswork (`log2(guesses)`).
3. Provide **educational attack-time estimates** under clearly-defined, labelled
   scenarios — without performing any attack.
4. Offer **configurable policy evaluation** that is explicitly independent of
   strength, to illustrate the limits of composition rules.
5. Support **privacy-preserving breach checking** via k-anonymity, on explicit
   request only.
6. Generate **cryptographically secure** passwords and passphrases with honest
   entropy reporting.
7. Keep the whole pipeline **privacy-respecting** (no storage, sanitized output)
   and **honest about limitations**.

## Research questions (illustrative)

- How does a pattern-aware estimate differ from a composition-based judgement for
  predictable but "complex-looking" passwords?
- How large is the gap between the theoretical entropy upper bound and the
  estimated guesswork for typical user passwords?
- How can breach exposure be checked without disclosing the password?

## Methodology

- **Design science / engineering**: build a working artifact and evaluate its
  behaviour on a controlled synthetic dataset.
- **Integration of established techniques**: zxcvbn for ordered-guessing
  estimation; the Pwned Passwords range API for k-anonymous breach checking;
  Python `secrets` for generation.
- **Reproducible evaluation**: a fixed synthetic dataset
  (`evaluation/dataset.py`) with per-category qualitative expectations; results
  written to CSV/JSON. See [EVALUATION.md](EVALUATION.md).

## Functional scope

Implemented: strength assessment, safe pattern detection, theoretical entropy
bound, estimated guessability, four-scenario attack-time estimates, configurable
policies (length-focused / legacy / custom), optional breach checking, secure
password and passphrase generation, sanitized report export, and an Arabic RTL
interface with an in-app methodology page.

Out of scope: authentication/credential management, real password cracking,
multilingual dictionary coverage, and any claim of guaranteed security.

## System requirements and architecture

- **Runtime:** Python 3.10+ (3.13 verified), Flask; no database.
- **Architecture:** application factory + blueprints; single-responsibility
  `services/` modules; strict request guards and response headers. See
  [ARCHITECTURE.md](ARCHITECTURE.md) and [DIAGRAMS.md](DIAGRAMS.md).

## Assessment mechanisms

See [ALGORITHMS.md](ALGORITHMS.md) for the equations and
[METHODOLOGY.md](METHODOLOGY.md) for interpretation. Key separations enforced
throughout: entropy vs guessability; policy compliance vs strength; theoretical
upper bound vs realistic estimate; ordered guesses vs brute-force space.

## Testing methodology

Automated pytest suite (**137 tests**, synthetic inputs, HIBP mocked) covering
analysis, entropy/attack math, policy, breach handling, generation, report
sanitization, privacy, and CSRF/same-origin. See [TESTING.md](TESTING.md).

## Evaluation scope

Behavioural demonstration over a 28-case synthetic dataset; **no measured
accuracy percentage is claimed** (agreement with zxcvbn is an integration check).
See [EVALUATION.md](EVALUATION.md).

## Limitations

- Estimates are educational approximations, not guarantees.
- The bundled word lists are small demonstration lists.
- No labelled ground-truth dataset and therefore no accuracy figure.
- Calibrated guessability is reported only up to a benchmarked input length (128);
  beyond that it is marked unavailable rather than estimated on a prefix.
- No multilingual/Arabic dictionary coverage.
- The in-memory rate limiter and range cache are per-process.

## Future research opportunities

- A labelled evaluation dataset and a defensible accuracy methodology.
- Multilingual dictionary and keyboard-layout coverage.
- Larger vetted word lists (e.g. EFF Large Wordlist) for passphrases.
- Optional client-side-only analysis mode to avoid sending passwords to a remote
  server when deployed.

## References

See the [README "References"](../README.md#references) and
[METHODOLOGY.md](METHODOLOGY.md). Primary sources actually relied upon:

1. D. L. Wheeler, *"zxcvbn: Low-Budget Password Strength Estimation"*, USENIX
   Security Symposium, 2016.
2. NIST SP 800-63B, *Digital Identity Guidelines: Authentication and
   Authenticator Management*.
3. Have I Been Pwned — Pwned Passwords range API documentation.
4. OWASP cheat sheets: Authentication, Password Storage, Credential Stuffing
   Prevention.
5. Python `secrets` module documentation.
