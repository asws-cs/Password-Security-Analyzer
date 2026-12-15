# Dictionaries, word lists, and dependency licenses

## Bundled demonstration lists

### `app/data/common_passwords_sample.txt`
- **What it is:** a small, clearly-labeled teaching sample of generic,
  publicly well-known weak passwords (the kind in every "worst passwords" list).
- **What it is NOT:** a comprehensive breach corpus. It contains **no exposed
  personal credentials** and **no real breach data**.
- **Matching:** case-insensitive, and compared against a de-leeted copy of the
  input (so `P@ssw0rd` matches `password`). The original password is never
  mutated.
- **Source/License:** hand-curated for this project from generic, non-personal
  examples; released into the public domain for use with this project.

### `app/data/passphrase_words.txt`
- **What it is:** a curated, neutral set of **2,600** short English words for the
  diceware-style passphrase generator (~11.34 bits/word).
- **What it is NOT:** production-grade. The UI and API always report the **true**
  per-word entropy from the actual list size, and flag `is_demo_list: true`.
- **Source/License:** hand-curated for this project from generic, neutral English
  vocabulary (no personal data, no profanity); released into the public domain
  for use with this project.

## Adding a larger list

### Larger passphrase word list (recommended for real use)
Replace the contents of `app/data/passphrase_words.txt` with a larger, vetted
list such as the **EFF Large Wordlist** (7,776 words, ~12.9 bits/word), licensed
**CC BY 3.0 US** by the Electronic Frontier Foundation. Keep the loader's format
(one word per line; `#` comments and blank lines ignored). Entropy is computed
from the file, so it updates automatically. If you redistribute the EFF list,
retain its attribution and license.

### Larger common-password list (optional)
You may append more generic common passwords to
`common_passwords_sample.txt` (one per line). Do **not**:
- bundle exposed **personal** credentials, or
- auto-download large breach dumps.

For broad coverage of breached passwords, prefer the **optional, explicit**
Have I Been Pwned range API (see [BREACH_CHECK.md](BREACH_CHECK.md)) rather than
shipping a large local dump. zxcvbn's own frequency dictionaries already provide
substantial dictionary/common-password coverage during strength estimation.

## Multilingual coverage
No Arabic or other multilingual **dictionary** coverage is implemented or
claimed. The application analyzes Unicode (including Arabic) input safely, but
its dictionary matching is limited to the bundled English demonstration list and
zxcvbn's English-centric frequency lists.

## Dependency licenses
| Dependency | Purpose | License |
|---|---|---|
| Flask | Web framework | BSD-3-Clause |
| Werkzeug / Jinja2 / Click / itsdangerous / MarkupSafe / Blinker | Flask stack | BSD-3-Clause |
| requests | HIBP range HTTP calls | Apache-2.0 |
| zxcvbn (Python port) | Strength estimation | MIT (per the package) |
| pytest | Testing (dev) | MIT |
| responses | Mocking HTTP in tests (dev) | Apache-2.0 |

License identifiers above reflect each project's commonly-published license;
consult each package's own metadata for the authoritative text and version.
