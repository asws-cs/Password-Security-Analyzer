"""Reproducible evaluation harness.

Runs the analyzer over the synthetic dataset and writes a results table
(CSV + JSON) plus a short machine-readable summary. The breach check is NOT
exercised here (no network dependency, fully offline and reproducible).

Usage (from the project root, venv active):
    python -m evaluation.evaluate
    python evaluation/evaluate.py

Outputs are written to evaluation/output/.
"""

from __future__ import annotations

import csv
import json
import os
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone

# Allow running as a script (python evaluation/evaluate.py) or as a module.
_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from app.services import analyzer  # noqa: E402
from evaluation.dataset import CASES, CATEGORY_EXPECTATION  # noqa: E402

OUTPUT_DIR = os.path.join(_HERE, "output")


def evaluate_case(case_id: str, category: str, value: str) -> dict:
    result = analyzer.analyze(value, policy_preset="length_focused")
    strength = result["strength"]
    legacy = analyzer.analyze(value, policy_preset="legacy_composition")["policy"]
    pattern_categories = sorted({p["category"] for p in result["patterns"]})
    return {
        "case_id": case_id,
        "category": category,
        "length": result["password_length"],
        "score": strength["score"],
        "label_en": strength["label_en"],
        "guesses_log10": strength["guesses_log10"],
        "display_score_100": strength["display_score_100"],
        "theoretical_upper_bound_bits": result["entropy"]["theoretical_upper_bound_bits"],
        "guesswork_bits": result["entropy"]["guesswork_bits"],
        "pattern_categories": ";".join(pattern_categories) if pattern_categories else "-",
        "policy_length_focused": result["policy"]["compliant"],
        "policy_legacy_composition": legacy["compliant"],
        "estimator": result["estimator"],
    }


def run() -> dict:
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    rows = [evaluate_case(cid, cat, val) for cid, cat, val in CASES]

    # Write CSV.
    csv_path = os.path.join(OUTPUT_DIR, "evaluation_results.csv")
    fieldnames = list(rows[0].keys())
    with open(csv_path, "w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    # Per-category aggregates.
    by_cat: dict[str, list[dict]] = defaultdict(list)
    for r in rows:
        by_cat[r["category"]].append(r)

    category_summary = {}
    for cat, items in by_cat.items():
        scores = [i["score"] for i in items]
        category_summary[cat] = {
            "count": len(items),
            "score_min": min(scores),
            "score_max": max(scores),
            "score_mean": round(sum(scores) / len(scores), 2),
            "expectation": CATEGORY_EXPECTATION.get(cat, ""),
        }

    summary = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "application": "Password Security Analyzer",
        "dataset_size": len(rows),
        "estimator": rows[0]["estimator"] if rows else "unknown",
        "categories": category_summary,
        "notes": [
            "All inputs are synthetic; no real personal passwords were used.",
            "Random-looking strings are NOT asserted to an exact score.",
            "If the app uses zxcvbn internally, agreement with zxcvbn is an "
            "integration check, not independent proof of scientific accuracy.",
            "No measured accuracy percentage is claimed; there is no labelled "
            "ground-truth dataset here.",
            "Dictionary coverage is limited to the bundled demonstration list "
            "plus zxcvbn's frequency lists; multilingual coverage is not claimed.",
            "Estimator output is a model-based estimate, not ground truth; "
            "guessability and times are approximations with explicit assumptions.",
        ],
    }
    json_path = os.path.join(OUTPUT_DIR, "evaluation_summary.json")
    with open(json_path, "w", encoding="utf-8") as fh:
        json.dump({"summary": summary, "rows": rows}, fh, ensure_ascii=False, indent=2)

    return {"csv": csv_path, "json": json_path, "summary": summary, "rows": rows}


def _print_table(rows: list[dict]) -> None:
    cols = ["case_id", "category", "length", "score", "label_en",
            "guesses_log10", "pattern_categories",
            "policy_length_focused", "policy_legacy_composition"]
    widths = {c: max(len(c), *(len(str(r[c])) for r in rows)) for c in cols}
    header = "  ".join(c.ljust(widths[c]) for c in cols)
    print(header)
    print("-" * len(header))
    for r in rows:
        print("  ".join(str(r[c]).ljust(widths[c]) for c in cols))


if __name__ == "__main__":
    out = run()
    _print_table(out["rows"])
    print()
    print("Category summary:")
    for cat, s in out["summary"]["categories"].items():
        print(f"  {cat:14s} n={s['count']} score[min={s['score_min']} "
              f"max={s['score_max']} mean={s['score_mean']}]  {s['expectation']}")
    print()
    print(f"CSV : {out['csv']}")
    print(f"JSON: {out['json']}")
