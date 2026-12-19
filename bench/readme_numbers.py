"""Print every number the README quotes, read straight from bench/numbers.json.

    python3 -m bench.readme_numbers

Nothing here measures or recomputes a rate: it only reads the committed bench/numbers.json (and
data/regexes.json, to split the "safe as published" rows into published fixes and project
regexes), so each README number can be checked against the run that produced it.
"""
from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NUMBERS = ROOT / "bench" / "numbers.json"
DEV_SET = ROOT / "data" / "regexes.json"


def print_dataset_size(name: str, summary: dict) -> None:
    hang = summary["measured_hang"]
    print(f"{name}: {summary['compile_in_python']} of {summary['regexes']} regexes compile in Python re; "
          f"{summary['advisory_vulnerable']} vulnerable and {summary['advisory_safe']} safe as published")
    print(f"{name}: measured hang (>= 1 s, <= 100,000 chars) on {hang['total']}: "
          f"{hang['advisory_vulnerable']} vulnerable as published, {hang['advisory_safe']} safe as published")


def print_safe_rows_that_hang(results: list[dict]) -> None:
    """The dev set's "safe as published" rows that hang, by where the label came from."""
    label_source = {row["id"]: row["label_source"] for row in json.loads(DEV_SET.read_text(encoding="utf-8"))}
    hanging = Counter(label_source[r["id"]] for r in results
                      if r["dataset"] == "dev" and r["compiles"] and r["label"] == "safe"
                      and r["measured"]["hangs"])
    totals = Counter(label_source[r["id"]] for r in results
                     if r["dataset"] == "dev" and r["compiles"] and r["label"] == "safe")
    for source in sorted(totals):
        print(f"dev: safe as published ({source}) that hang: {hanging[source]} of {totals[source]}")


def print_tool_table(name: str, tools: dict) -> None:
    print(f"{name}: {'tool':11} {'recall':>7} {'precision':>9} {'proven':>7} {'proven recall':>13} "
          f"{'valid':>6} {'median chars':>12} {'median s':>9} {'clear but hangs':>15}")
    for tool, t in tools.items():
        static = t["static_vs_advisory"]
        print(f"{name}: {tool:11} {static['recall']!s:>7} {static['precision']!s:>9} "
              f"{t['proven']['on_advisory_vulnerable']:>7} {t['proven']['recall_vs_advisory']!s:>13} "
              f"{t['witness_validity']['rate']!s:>6} {t['median_attack_chars']!s:>12} "
              f"{t['seconds_per_regex']['median']!s:>9} {len(t['clear_but_measured_hang']):>15}")


def print_recall_differences(name: str, summary: dict) -> None:
    for kind in ("static", "proven"):
        d = summary[f"recall_difference_{kind}"]
        print(f"{name}: {kind} recall, hangproof minus {d['best_baseline']}: {d['difference']} "
              f"(95% CI {d['low']} to {d['high']}, {d['n']} vulnerable regexes, "
              f"{d['resamples']} paired bootstrap resamples, seed {d['seed']})")


def print_claims(name: str, summary: dict) -> None:
    claims = summary["hangproof_claims"]
    print(f"{name}: hangproof HANGS_PROVEN claims {claims['hangs_proven_claims']}, "
          f"confirmed by the bench's own measurement {claims['confirmed_by_bench']}")


def main() -> int:
    numbers = json.loads(NUMBERS.read_text(encoding="utf-8"))
    env = numbers["environment"]
    print(f"run: CPython {env['python']}, {env['cpu_count']} CPUs, hangproof {env['hangproof']}, "
          f"regexploit {env['regexploit']}, recheck {', '.join(env['recheck'])}, finished {env['finished_utc']}")
    for name, summary in numbers["datasets"].items():
        if "missing" in summary:
            print(f"{name}: not in this run ({summary['missing']})")
            continue
        print()
        print_dataset_size(name, summary)
        if name == "dev":
            print_safe_rows_that_hang(numbers["regexes"])
        print_tool_table(name, summary["tools"])
        print_recall_differences(name, summary)
        print_claims(name, summary)
    return 0


if __name__ == "__main__":
    sys.exit(main())
