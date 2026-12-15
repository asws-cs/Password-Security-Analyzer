# User guide

A step-by-step walkthrough of the implemented features. The interface is
**Arabic (right-to-left)**; English technical terms are shown alongside the
Arabic labels. Screenshots are in [`docs/screenshots/`](screenshots/).

> **Use synthetic / demonstration passwords.** This is an educational analysis
> tool. Do not type a password you actually use anywhere.

## 1. Analyze a password

![Main interface](screenshots/01-main-interface.png)

1. Open `http://127.0.0.1:5000/`.
2. Type a demonstration password into **تحليل كلمة المرور** (*Analyze password*).
   - **إظهار / مسح** reveal or clear the field.
   - **سياسة التقييم** selects the policy preset (length-focused or legacy).
   - **تقييم فوري أثناء الكتابة** enables live evaluation while typing.
3. Press **تحليل كلمة المرور** (*Analyze password*).

The verdict panel (**الحكم على القوة**) shows the strength label (Very weak …
Very strong), the `score` (0–4), a 0–100 presentation meter, the password
length, the analyzed length, the estimator name (`zxcvbn`), and the estimated
guess count.

![Analysis result](screenshots/02-password-analysis.png)

## 2. Read the analysis details

The **تفاصيل التحليل** (*Analysis details*) panel has four tabs:

### Patterns (الأنماط)
Safe **categories** of weakness (dictionary word, date/year, sequence, keyboard
walk, repeat, etc.), each with its source (`zxcvbn` or `local`) and a span
length. **No fragment of your password is ever shown.**

### Entropy (الإنتروبيا)
Two clearly separated numbers:

![Strength and entropy](screenshots/03-strength-and-entropy.png)

- **Estimated guesswork** = `log2(estimated ordered guesses)` — resistance to
  ordered guessing, not proven Shannon entropy.
- **Theoretical upper bound** = `H = L × log2(R)` — a naive upper bound assuming
  uniform random generation (usually far above real guessability).

### Attack scenarios (سيناريوهات الكسر)
Estimated guessing time under four illustrative scenarios, each with its assumed
guesses/second and whether that rate is a default or user-configured.

![Attack scenarios](screenshots/04-attack-scenarios.png)

### Policy (السياسة)
A pass/fail breakdown against the selected policy, with an explicit reminder that
**policy compliance is independent of strength**.

![Policy](screenshots/05-password-policy.png)

## 3. Check breach exposure (optional)

![Breach check and report](screenshots/06-breach-and-report.png)

Press **تشغيل فحص التسريبات** (*Run breach check*). This is the only feature
that contacts the internet. It sends a 5-character SHA-1 prefix (k-anonymity) to
Have I Been Pwned and reports one of:

- **found** (with an occurrence count) — the password is in the dataset; do not use it;
- **not found** — not in *this* corpus (**not** proof it is safe);
- **unavailable** — the service could not be reached.

## 4. Export a sanitized report

In **التقرير المُعقَّم** (*Sanitized report*), use **تنزيل JSON** (*Download
JSON*) or **طباعة** (*Print*). The report contains **no password, generated
secret, matched substring, or hash** — only server-defined text plus validated
numeric/enumerated fields. It can still reveal characteristics such as the
password length and strength label.

## 5. Generate a secure password

![Password generator](screenshots/07-password-generator.png)

In **مولّد كلمات المرور**, set the length and character classes, then press
**توليد كلمة مرور**. The generator uses Python's `secrets` module and reports
honest entropy (`alphabet N · entropy ≈ … bits`). **نسخ** copies the value; it
is never logged or stored.

## 6. Generate a passphrase

![Passphrase generator](screenshots/08-passphrase-generator.png)

Switch to **عبارة مرور**, choose the number of words and separator, then press
**توليد عبارة مرور**. Entropy is computed from the actual word-list size
(`words × log2(N)`) and the bundled list is flagged as a small demonstration list.

## 7. Read the methodology page

![Methodology page](screenshots/09-methodology-page.png)

**المنهجية** (*Methodology*) explains how each number is computed, the
assumptions behind the entropy formula, and where the estimates can mislead.

---

### What the tool does **not** do
- It does not store, verify, or manage credentials (it is not an authentication system).
- It does not perform real attacks against any service, account, or user.
- It does not guarantee that a password is safe — all figures are educational estimates.
