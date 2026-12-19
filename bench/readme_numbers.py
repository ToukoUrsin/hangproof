"""Print every number the README quotes, read straight from bench/numbers.json.

    python3 -m bench.readme_numbers

Nothing here measures or recomputes a rate: it only reads the committed bench/numbers.json,
bench/scan_known.json, bench/patch_vs_fix.json and data/regexes.json (to split the "safe as published" rows into published
fixes and project regexes), so each README number can be checked against the run behind it.
"""
from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

from bench import measure

ROOT = Path(__file__).resolve().parent.parent
NUMBERS = ROOT / "bench" / "numbers.json"
DEV_SET = ROOT / "data" / "regexes.json"
SCAN_KNOWN = ROOT / "bench" / "scan_known.json"
PATCH_VS_FIX = ROOT / "bench" / "patch_vs_fix.json"


def print_dataset_size(name: str, summary: dict) -> None:
    hang = summary["measured_hang"]
    print(f"{name}: {summary['compile_in_python']} of {summary['regexes']} regexes compile in Python re; "
          f"{summary['advisory_vulnerable']} vulnerable and {summary['advisory_safe']} safe as published")
    print(f"{name}: measured hang (>= 1 s, <= 100,000 chars) on {hang['total']}: "
          f"{hang['advisory_vulnerable']} vulnerable as published, {hang['advisory_safe']} safe as published")


def print_safe_rows_that_hang(redacted: dict) -> None:
    """The dev set's "safe as published" rows that hang, by where the label came from.

    These rows are withheld from numbers.json (responsible disclosure), so the counts come from
    its "redacted" block and the totals from data/regexes.json.
    """
    dev_rows = json.loads(DEV_SET.read_text(encoding="utf-8"))
    totals = Counter(row["label_source"] for row in dev_rows if row["label"] == "safe" and row["compiles"])
    hanging = redacted["hanging_by_label_source"]
    parts = " + ".join(f"{hanging.get(source, 0)} of {totals[source]} {source}" for source in sorted(totals))
    print(f"dev: safe as published that hang: {sum(hanging.get(s, 0) for s in totals)} = {parts}")


def print_tool_table(name: str, tools: dict) -> None:
    """Per tool: against the published labels, then against measured hangs, then the evidence."""
    print(f"{name}: {'tool':11} {'recall':>7} {'precision':>9} {'meas.recall':>11} {'meas.prec':>9} "
          f"{'proven':>7} {'proven recall':>13} {'valid':>6} {'median chars':>12} {'median s':>9} "
          f"{'clear but hangs':>15}")
    for tool, t in tools.items():
        static, measured = t["static_vs_advisory"], t["static_vs_measured"]
        print(f"{name}: {tool:11} {static['recall']!s:>7} {static['precision']!s:>9} "
              f"{measured['recall']!s:>11} {measured['precision']!s:>9} "
              f"{t['proven']['on_advisory_vulnerable']:>7} {t['proven']['recall_vs_advisory']!s:>13} "
              f"{t['witness_validity']['rate']!s:>6} {t['median_attack_chars']!s:>12} "
              f"{t['seconds_per_regex']['median']!s:>9} {len(t['clear_but_measured_hang']) + t.get('clear_but_measured_hang_withheld', 0):>15}")


def print_recall_differences(name: str, summary: dict) -> None:
    for kind in ("static", "proven"):
        d = summary[f"recall_difference_{kind}"]
        includes_zero = "includes 0" if d["low"] <= 0 <= d["high"] else "excludes 0"
        print(f"{name}: {kind} recall, hangproof minus {d['best_baseline']}: {d['difference']} "
              f"(95% CI {d['low']} to {d['high']}, {includes_zero}; {d['n']} vulnerable regexes, "
              f"{d['resamples']} paired bootstrap resamples, seed {d['seed']})")


# An attack can only flip between runs if it was timed at the last size the cap allows (any
# earlier size that fell short is simply grown again) and landed within a factor of two of the
# 1 s line: 1-2 s if it hung, 0.5-1 s if it did not.
BORDERLINE_FACTOR = 2.0


def is_borderline(witness: dict | None) -> bool:
    if not witness or not witness.get("curve"):
        return False
    slowest = max(seconds for _, seconds in witness["curve"])
    if witness["hangs"]:
        at_last_size = witness["length"] > measure.CAP_CHARS // 2
        near_line = slowest < measure.HANG_SECONDS * BORDERLINE_FACTOR
        return at_last_size and not witness["killed"] and near_line
    return slowest >= measure.HANG_SECONDS / BORDERLINE_FACTOR


def print_borderline(name: str, results: list[dict]) -> None:
    """Published-vulnerable rows whose proven/not-proven outcome could flip on a rerun."""
    counts = Counter(tool for row in results
                     if row["dataset"] == name and row["label"] == "vulnerable" and row.get("tools")
                     for tool, entry in row["tools"].items() if is_borderline(entry["witness"]))
    print(f"{name}: borderline attacks on published-vulnerable rows (could flip proven on a rerun): "
          + ", ".join(f"{tool} {counts[tool]}" for tool in ("hangproof", "recheck", "regexploit")))


def print_claims(name: str, claims: dict) -> None:
    print(f"{name}: hangproof HANGS_PROVEN claims {claims['hangs_proven_claims']}, "
          f"confirmed by the bench's own measurement {claims['confirmed_by_bench']}; "
          f"unconfirmed: {', '.join(claims['unconfirmed_ids']) or 'none'}")


def print_combined_claims(summaries: list[dict]) -> None:
    claimed = sum(s["hangproof_claims"]["hangs_proven_claims"] for s in summaries)
    confirmed = sum(s["hangproof_claims"]["confirmed_by_bench"] for s in summaries)
    print(f"all datasets: hangproof HANGS_PROVEN claims {claimed}, confirmed by the bench {confirmed}")


def print_scan_known() -> None:
    """The real-release scan: its summary, and the found regexes it did not prove."""
    scan = json.loads(SCAN_KNOWN.read_text(encoding="utf-8"))
    summary = scan["summary"]
    print("scan_known: " + ", ".join(f"{key} {value}" for key, value in summary.items()))
    print(f"scan_known: misses (not found at file and line): "
          f"{summary['cases'] - summary['found_at_right_file_and_line']}")
    for case in scan["cases"]:
        found = case["vulnerable"]
        if found.get("found") and not found.get("proven"):
            print(f"scan_known: found, not proven: {case['id']} ({found['verdict']}, "
                  f"{found['longest_seconds']} s at {found['longest_input']} chars)")


def print_patch_vs_fix() -> None:
    """The published-patch study: its aggregate counts (withheld cases are inside them)."""
    if not PATCH_VS_FIX.exists():
        print("patch_vs_fix: bench/patch_vs_fix.json not present")
        return
    summary = json.loads(PATCH_VS_FIX.read_text(encoding="utf-8"))["summary"]
    print("patch_vs_fix: " + ", ".join(f"{key} {value}" for key, value in summary.items()))


def main() -> int:
    numbers = json.loads(NUMBERS.read_text(encoding="utf-8"))
    env = numbers["environment"]
    print(f"run: CPython {env['python']}, {env['cpu_count']} CPUs, hangproof {env['hangproof']}, "
          f"regexploit {env['regexploit']}, recheck {', '.join(env['recheck'])}, finished {env['finished_utc']}")
    present = []
    for name, summary in numbers["datasets"].items():
        if "missing" in summary:
            print(f"{name}: not in this run ({summary['missing']})")
            continue
        present.append(summary)
        print()
        print_dataset_size(name, summary)
        if name == "dev":
            print_safe_rows_that_hang(numbers["redacted"])
        print_tool_table(name, summary["tools"])
        print_recall_differences(name, summary)
        print_claims(name, summary["hangproof_claims"])
        print_borderline(name, numbers["regexes"])
    print()
    print_combined_claims(present)
    print()
    print_scan_known()
    print_patch_vs_fix()
    return 0


if __name__ == "__main__":
    sys.exit(main())
