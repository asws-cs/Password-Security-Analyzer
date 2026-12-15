# Evaluation

The project includes a **reproducible, fully offline** evaluation harness that
runs the analyzer over a fixed synthetic dataset and summarises the results by
category. It demonstrates expected behaviour; it is **not** a measured-accuracy
claim (see "Scope and honesty" below).

## Running the evaluation

```bash
python -m evaluation.evaluate
# or
python evaluation/evaluate.py
```

It prints a per-case table and a category summary, and writes:

- `evaluation/output/evaluation_results.csv`
- `evaluation/output/evaluation_summary.json`

The dataset is a fixed set of **synthetic** inputs defined in
`evaluation/dataset.py`; there are no real or personal passwords, and no network
access is involved.

## Verified result (this environment)

Run on **Python 3.13.2 / Windows 11** on **2026-12-15**. Dataset size: **28
cases** across **8 categories**.

| Category | n | score min | score max | score mean | Expectation (qualitative) |
|---|---:|---:|---:|---:|---|
| `common` | 5 | 0 | 0 | 0.00 | Very weak/weak; flagged as common or dictionary |
| `sequential` | 4 | 0 | 0 | 0.00 | Weak; flagged as a sequence/keyboard walk |
| `repeated` | 3 | 0 | 0 | 0.00 | Weak; flagged as repeat / repeated block |
| `substitution` | 3 | 0 | 3 | 1.33 | Should remain weak; leet is reversed by the estimator |
| `word_year` | 4 | 1 | 3 | 2.00 | Weak/moderate despite mixed classes |
| `passphrase` | 3 | 4 | 4 | 4.00 | Strong/very strong from length alone |
| `random_like` | 3 | 4 | 4 | 4.00 | Moderate-to-very-strong; high per-character entropy |
| `unicode` | 3 | 4 | 4 | 4.00 | Analyzed without error; strength varies with structure |

## What it demonstrates

- Predictable structure (common passwords, sequences, repeats, dates) measurably
  reduces the estimated strength and is flagged with safe pattern categories.
- Mixed character classes do **not** rescue predictable passwords — `word_year`
  cases stay weak/moderate.
- Length drives passphrase strength (all passphrase cases score 4).
- The pipeline handles **Unicode** (including Arabic) input without error.

## Where estimates can mislead (honest example)

The dataset deliberately includes a case (`l33th@x0r`) that scores *Strong*
because "leethaxor" is not common enough in zxcvbn's dictionaries for its l33t
reversal to fire. This is kept as a reminder that **estimator output is not
ground truth**.

## Scope and honesty

- Because the app uses zxcvbn internally, agreement with zxcvbn is an
  **integration check**, not independent proof of scientific accuracy.
- **No measured accuracy percentage is claimed.** There is no labelled
  ground-truth dataset here; producing a defensible accuracy figure would require
  one plus an agreed evaluation method.
- Dictionary coverage is limited to the bundled demonstration list plus zxcvbn's
  English-centric frequency lists; **no multilingual/Arabic dictionary coverage**
  is claimed.

See [METHODOLOGY.md](METHODOLOGY.md) for the full interpretation.
