"""Re-run hangproof on a sample of the benchmark's rows and compare with the committed results.

    python3 -m bench.spot_check                      # 20 random development advisory rows
    python3 -m bench.spot_check --rows 50 --seed 7   # another sample
    python3 -m bench.spot_check --heldout            # plus all 40 held-out advisory rows

The full bench (bench/run.sh) needs pip and npm to install the two comparison tools. This check
needs nothing but Python 3.11+: it runs hangproof on the sampled rows, statically and with its
own proof, and compares both verdicts with the per-row results stored in bench/numbers.json.
About two minutes for the default sample on 2 CPUs.

It only ever touches rows published as vulnerable, the only per-row results bench/numbers.json
publishes (see bench/redact.py), so it never names a regex that is not a published vulnerability.

A proof is a timing, so a row can flip between "proven" and "can hang" from one run to the next
when its attack lands near the 1 s line at the 100,000-character cap. Such rows are marked
borderline; a mismatch on one is run-to-run noise, any other mismatch is a real difference.
"""
from __future__ import annotations

import argparse
import json
import os
import random
import sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from bench import datasets, measure, ours
from bench.readme_numbers import is_borderline

ROOT = Path(__file__).resolve().parent.parent
NUMBERS = ROOT / "bench" / "numbers.json"
DATASET_FILES = {"dev": ROOT / "data" / "regexes.json", "heldout": ROOT / "data" / "heldout.json"}
DEFAULT_ROWS = 20
DEFAULT_SEED = 20261220


def stored_rows() -> list[dict]:
    """The committed per-row results, joined with each row's pattern; advisory rows only."""
    patterns = {}
    for name, path in DATASET_FILES.items():
        patterns.update({row["key"]: row for row in datasets.load(name, path)})
    numbers = json.loads(NUMBERS.read_text(encoding="utf-8"))
    rows = []
    for result in numbers["regexes"]:
        if result["label"] != "vulnerable" or not result["compiles"]:
            continue
        source = patterns[result["key"]]
        rows.append({**result, "pattern": source["pattern"], "flags": source["flags"]})
    return rows


def select(rows: list[dict], count: int, seed: int, with_heldout: bool) -> list[dict]:
    """count development rows drawn with random.Random(seed), plus every held-out row if asked."""
    dev = sorted((row for row in rows if row["dataset"] == "dev"), key=lambda row: row["id"])
    picked = random.Random(seed).sample(dev, min(count, len(dev)))
    if with_heldout:
        heldout = (row for row in rows if row["dataset"] == "heldout")
        picked += sorted(heldout, key=lambda row: row["id"])
    return picked


def is_near_line(row: dict) -> bool:
    """Could this row's proof flip on a rerun? Its attack was timed near 1 s at the cap."""
    claim = row["hangproof_claim"]
    at_cap = claim["longest_input"] > measure.CAP_CHARS // 2
    proven_at_cap = claim["verdict"] == "hangs-proven" and at_cap
    return (proven_at_cap or claim["verdict"] == "can-hang"
            or is_borderline(row["tools"]["hangproof"]["witness"]))


def rerun(row: dict) -> dict:
    """hangproof's static verdict and its verdict with proof, now (runs in a worker)."""
    flags = datasets.flag_bits(row["flags"])
    return {"static": ours.analyse(row["pattern"], flags, row["mode"]).status,
            "proof": ours.claim(row["pattern"], flags, row["mode"], fix=False)["verdict"]}


def compare(row: dict, fresh: dict) -> dict:
    stored = {"static": row["tools"]["hangproof"]["status"],
              "proof": row["hangproof_claim"]["verdict"]}
    return {"id": row["id"], "dataset": row["dataset"], "stored": stored, "fresh": fresh,
            "static_match": stored["static"] == fresh["static"],
            "proof_match": stored["proof"] == fresh["proof"],
            "borderline": is_near_line(row)}


def is_real_mismatch(result: dict) -> bool:
    """A static verdict involves no timing, so any change in it is real; a proof change is real
    only on a row whose attack was not timed near the line."""
    return not result["static_match"] or (not result["proof_match"] and not result["borderline"])


def summary(results: list[dict]) -> dict:
    real = [r for r in results if is_real_mismatch(r)]
    noise = [r for r in results if not r["proof_match"] and not is_real_mismatch(r)]
    return {"rows": len(results),
            "static_matches": sum(r["static_match"] for r in results),
            "proof_matches": sum(r["proof_match"] for r in results),
            "borderline_rows": sum(r["borderline"] for r in results),
            "mismatches_within_noise": len(noise),
            "real_mismatches": len(real)}


def print_report(results: list[dict], totals: dict, environment: dict) -> None:
    for r in results:
        mark = "ok  " if r["static_match"] and r["proof_match"] else "DIFF"
        note = "  (borderline: near the 1 s line at the cap)" if r["borderline"] else ""
        print(f"{mark} {r['dataset']:8} {r['id'][:52]:52} "
              f"static {r['stored']['static']}->{r['fresh']['static']}  "
              f"proof {r['stored']['proof']}->{r['fresh']['proof']}{note}")
    print(f"\ncompared with bench/numbers.json (run finished {environment['finished_utc']}, "
          f"CPython {environment['python']}):")
    print(f"  static verdicts match on {totals['static_matches']} of {totals['rows']} rows; "
          f"proof verdicts match on {totals['proof_matches']} of {totals['rows']}")
    print(f"  {totals['borderline_rows']} of the rows are borderline: their proof can flip between runs; "
          f"{totals['mismatches_within_noise']} mismatch(es) within that noise")
    print(f"  {totals['real_mismatches']} mismatch(es) outside the noise "
          f"(a different tool version or a much slower machine)")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--rows", type=int, default=DEFAULT_ROWS, help="development rows to sample")
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    parser.add_argument("--heldout", action="store_true", help="also every held-out advisory row")
    parser.add_argument("--workers", type=int, default=max(1, min(2, os.cpu_count() or 1)))
    args = parser.parse_args(argv)

    rows = select(stored_rows(), args.rows, args.seed, args.heldout)
    with ProcessPoolExecutor(max_workers=args.workers) as pool:
        fresh = list(pool.map(rerun, rows))
    results = [compare(row, now) for row, now in zip(rows, fresh)]
    totals = summary(results)
    environment = json.loads(NUMBERS.read_text(encoding="utf-8"))["environment"]
    print_report(results, totals, environment)
    return 1 if totals["real_mismatches"] else 0


if __name__ == "__main__":
    sys.exit(main())
