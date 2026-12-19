"""Split the bench's results into a public file and a private one, for responsible disclosure.

A regex that is not a published vulnerability (labelled safe: a published fix, a regex from a
project's source, or a safe held-out row) but that the bench measured hanging CPython may be an
unreported problem in a release people run today. Withholding only those rows would not hide
them: data/regexes.json lists every row, so the missing ones could be found by elimination. The
public bench/numbers.json therefore keeps no per-regex record of ANY row labelled safe, and no
mention of their ids in the summaries; they appear only inside aggregate counts. The complete
results go to bench/_work/full.json, which is gitignored. Published-vulnerable rows, whose
advisories are public, stay named with their witnesses.

    python3 -m bench.redact     # rewrite bench/numbers.json from bench/_work/full.json
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PUBLIC_PATH = ROOT / "bench" / "numbers.json"
FULL_PATH = ROOT / "bench" / "_work" / "full.json"
DEV_SET = ROOT / "data" / "regexes.json"
RULE = ("no row labelled safe as published is listed (hanging or not, so the hanging ones cannot "
        "be found by elimination); they count only in aggregates; full detail is in the "
        "gitignored bench/_work/full.json")


def is_withheld(row: dict) -> bool:
    """Safe as published: listed nowhere, whether or not the bench measured it hanging."""
    return row["label"] == "safe"


def _hangs(row: dict) -> bool:
    return bool(row.get("measured", {}).get("hangs"))


def scrub(value, names: set[str]):
    """value with every string in names removed from lists and from dictionary keys.

    A list of ids that loses entries gets a sibling "<key>_withheld" with the number removed, so
    a count read from the list's length (e.g. clear_but_measured_hang) can still be completed.
    """
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            if key in names:
                continue
            out[key] = scrub(item, names)
            if isinstance(item, list) and len(out[key]) < len(item):
                out[f"{key}_withheld"] = len(item) - len(out[key])
        return out
    if isinstance(value, list):
        return [scrub(item, names) for item in value if not (isinstance(item, str) and item in names)]
    return value


def _label_sources() -> dict[str, str]:
    """Development id -> label_source; the withheld rows are counted by it, never listed."""
    rows = json.loads(DEV_SET.read_text(encoding="utf-8"))
    return {row["id"]: row["label_source"] for row in rows}


def _count_by(rows: list[dict], key) -> dict[str, int]:
    counts: dict[str, int] = {}
    for row in rows:
        counts[key(row)] = counts.get(key(row), 0) + 1
    return counts


def public_numbers(full: dict) -> dict:
    """The numbers with every safe-labelled row reduced to its share of the aggregate counts."""
    hidden = [row for row in full["regexes"] if is_withheld(row)]
    names = {row["id"] for row in hidden} | {row["key"] for row in hidden}
    public = scrub({key: value for key, value in full.items() if key != "regexes"}, names)
    public["regexes"] = [row for row in full["regexes"] if not is_withheld(row)]
    label_source = _label_sources()
    public["redacted"] = {
        "rows": len(hidden),
        "by_dataset": _count_by(hidden, lambda row: row["dataset"]),
        "hanging_by_label_source": _count_by(
            [row for row in hidden if _hangs(row)],
            lambda row: label_source.get(row["id"], row["dataset"])),
        "rule": RULE,
    }
    return public


def write_both(full: dict, public_path: Path = PUBLIC_PATH, full_path: Path = FULL_PATH) -> None:
    full_path.parent.mkdir(parents=True, exist_ok=True)
    full_path.write_text(json.dumps(full, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    public = public_numbers(full)
    public_path.write_text(json.dumps(public, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")


def main() -> int:
    public = public_numbers(json.loads(FULL_PATH.read_text(encoding="utf-8")))
    PUBLIC_PATH.write_text(json.dumps(public, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {PUBLIC_PATH.relative_to(ROOT)}: {public['redacted']['rows']} rows withheld")
    return 0


if __name__ == "__main__":
    sys.exit(main())
