"""Run hangproof and three baselines on the cited datasets and write bench/numbers.json.

Run from the repository root after bench/run.sh has installed the baselines:

    python3 -m bench.bench [--datasets dev heldout] [--workers N] [--only ID ...] [--out PATH]

Every tool is reduced to the same verdict (flagged / clear / abstain) and every attack string a
tool offers is grown and timed by the same harness (bench.measure) under the regex's real call
mode, so no tool is credited with a hang that was not measured here. See bench/METHOD.md.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import re
import sys
import time
import warnings
from collections import Counter
from concurrent.futures import ProcessPoolExecutor, as_completed
from importlib import metadata
from pathlib import Path

import hangproof
from bench import datasets, measure, ours, redact, stats
from bench.baselines import recheck_tool, regexploit_tool, safe_regex
from bench.verdict import CLEAR, FLAGGED

ROOT = Path(__file__).resolve().parent.parent
DATASETS = {"dev": ROOT / "data" / "regexes.json", "heldout": ROOT / "data" / "heldout.json"}
TOOLS = ("hangproof", "regexploit", "recheck", "safe-regex")
BASELINES = TOOLS[1:]
LANGUAGES = ("python", "js", "other")
MAX_ATTACKS_MEASURED = 3


def compile_error(pattern: str, flags: int) -> str | None:
    try:
        re.compile(pattern, flags)
    except (re.error, OverflowError, RecursionError) as error:
        return f"{type(error).__name__}: {error}"
    return None


def measure_attacks(row: dict, flags: int, attacks) -> dict | None:
    """Grow up to MAX_ATTACKS_MEASURED of a tool's attacks; keep the first that hangs."""
    witness = None
    for attack in attacks[:MAX_ATTACKS_MEASURED]:
        try:
            grown = measure.grow(row["pattern"], flags, row["mode"], attack)
        except measure.MeasureError as error:
            witness = {"hangs": False, "error": str(error)}
            continue
        witness = {"hangs": grown.hangs, "length": grown.length, "seconds": grown.seconds,
                   "killed": grown.killed, "curve": grown.curve}
        if grown.hangs:
            break
    return witness


def tool_entry(row: dict, flags: int, verdict) -> dict:
    return {
        "status": verdict.status,
        "detail": verdict.detail,
        "seconds": round(verdict.seconds, 4),
        "witness": measure_attacks(row, flags, verdict.attacks) if verdict.attacks else None,
    }


def measured_label(tools: dict) -> dict:
    """Ground truth (b): did any tool's attack, measured by the bench, make re run >= 1 s?"""
    hanging = {name: entry["witness"] for name, entry in tools.items()
               if entry["witness"] and entry["witness"]["hangs"]}
    return {
        "hangs": bool(hanging),
        "by": sorted(hanging),
        "shortest_chars": min((w["length"] for w in hanging.values()), default=None),
    }


def evaluate(job: tuple[dict, dict]) -> dict:
    """Every tool's verdict and measured witness for one regex (runs in a worker process)."""
    row, recheck_raw = job
    flags = datasets.flag_bits(row["flags"])
    result = {key: row[key] for key in ("key", "id", "dataset", "label", "mode", "lang", "flags")}
    if row.get("flags_not_expressed"):
        result["flags_not_expressed"] = row["flags_not_expressed"]
    error = compile_error(row["pattern"], flags)
    result["compiles"] = error is None
    if error:
        result["compile_error"] = error
        return result
    verdicts = {
        "hangproof": ours.analyse(row["pattern"], flags, row["mode"]),
        "regexploit": regexploit_tool.analyse(row["pattern"], flags),
        "recheck": recheck_tool.verdict(recheck_raw),
        "safe-regex": safe_regex.analyse(row["pattern"], flags),
    }
    result["tools"] = {name: tool_entry(row, flags, v) for name, v in verdicts.items()}
    result["hangproof_claim"] = ours.claim(row["pattern"], flags, row["mode"])
    result["measured"] = measured_label(result["tools"])
    return result


def _quiet_pattern_warnings() -> None:
    """Silence re's FutureWarnings about pattern spelling ("possible nested set") in workers.

    Real-world patterns raise them once per compile and per tool, which buries the progress
    log, and they say nothing about hangs.
    """
    warnings.simplefilter("ignore", FutureWarning)


def run_all(rows: list[dict], recheck_raw: dict, workers: int) -> list[dict]:
    jobs = [(row, recheck_raw.get(row["key"], {"status": "unknown"})) for row in rows]
    results = []
    with ProcessPoolExecutor(max_workers=workers, initializer=_quiet_pattern_warnings) as pool:
        futures = {pool.submit(evaluate, job): job[0]["key"] for job in jobs}
        for done, future in enumerate(as_completed(futures), start=1):
            results.append(future.result())
            print(f"[{done}/{len(jobs)}] {futures[future]}", file=sys.stderr, flush=True)
    return sorted(results, key=lambda r: r["key"])


def _flagged(entry: dict) -> bool:
    return entry["status"] == FLAGGED


def _proven(entry: dict) -> bool:
    return bool(entry["witness"] and entry["witness"]["hangs"])


def _by_language(scored: list[dict], statuses: list[str], advisory: list[bool]) -> dict:
    """Static confusion per source language: JS regexes run under Python semantics here."""
    by_language = {}
    for language in LANGUAGES:
        subset = [i for i, r in enumerate(scored) if r["lang"] == language]
        if subset:
            by_language[language] = stats.confusion([statuses[i] for i in subset],
                                                    [advisory[i] for i in subset]).as_dict()
    return by_language


def tool_summary(scored: list[dict], tool: str) -> dict:
    entries = [r["tools"][tool] for r in scored]
    statuses = [e["status"] for e in entries]
    advisory = [r["label"] == "vulnerable" for r in scored]
    measured = [r["measured"]["hangs"] for r in scored]
    offered = [e["witness"] for e in entries if e["witness"]]
    hanging = [(r, r["tools"][tool]["witness"]) for r in scored if _proven(r["tools"][tool])]
    proven_vulnerable = sum(r["label"] == "vulnerable" for r, _ in hanging)
    seconds = [e["seconds"] for e in entries]
    return {
        "static_vs_advisory": stats.confusion(statuses, advisory).as_dict(),
        "static_vs_measured": stats.confusion(statuses, measured).as_dict(),
        # The costliest error: the tool called a regex clear and some tool's attack hung it.
        "clear_but_measured_hang": [r["id"] for r, e in zip(scored, entries)
                                    if e["status"] == CLEAR and r["measured"]["hangs"]],
        "static_vs_advisory_by_source_language": _by_language(scored, statuses, advisory),
        "proven": {
            "total": len(hanging),
            "on_advisory_vulnerable": proven_vulnerable,
            "on_advisory_safe": len(hanging) - proven_vulnerable,
            "recall_vs_advisory": stats.rounded(proven_vulnerable / sum(advisory)) if any(advisory) else None,
        },
        "witness_validity": {
            "offered": len(offered),
            "hang": len(hanging),
            "rate": stats.rounded(len(hanging) / len(offered)) if offered else None,
        },
        "median_attack_chars": stats.median([w["length"] for _, w in hanging]),
        "seconds_per_regex": {
            "median": stats.rounded(stats.median(seconds), 4),
            "p95": stats.rounded(stats.percentile(seconds, 0.95), 4),
            "total": stats.rounded(sum(seconds), 2),
        },
    }


def claims_summary(scored: list[dict]) -> dict:
    """hangproof's own HANGS_PROVEN claims, checked against the bench's measurement."""
    claimed = [r for r in scored if r["hangproof_claim"]["verdict"] == "hangs-proven"]
    advisory = [r for r in claimed if r["label"] == "vulnerable"]
    unconfirmed = [r["id"] for r in claimed
                   if not (r["tools"]["hangproof"]["witness"] or {}).get("hangs")]
    return {
        "verdicts": dict(Counter(r["hangproof_claim"]["verdict"] for r in scored)),
        "hangs_proven_claims": len(claimed),
        "confirmed_by_bench": len(claimed) - len(unconfirmed),
        "unconfirmed_ids": unconfirmed,
        # The fix search on each claimed hang (ours.claim): rewrites that mean
        # the same and no longer hang, those whose every step has a proof, and
        # those that mean the same but still hang.
        "verified_fixes": sum(r["hangproof_claim"].get("fix") == "verified" for r in claimed),
        "exact_fixes": sum(bool(r["hangproof_claim"].get("fix_exact")) for r in claimed),
        "partial_fixes": sum(r["hangproof_claim"].get("fix") == "partial" for r in claimed),
        # The fix rate the README quotes: on the rows published as vulnerable only.
        "advisory_hangs_proven_claims": len(advisory),
        "advisory_verified_fixes": sum(r["hangproof_claim"].get("fix") == "verified" for r in advisory),
        "seconds_with_proof": {
            "median": stats.median([r["hangproof_claim"]["seconds"] for r in scored]),
            "total": stats.rounded(sum(r["hangproof_claim"]["seconds"] for r in scored), 1),
        },
    }


def recall_difference(scored: list[dict], recall_by_tool: dict, hit) -> dict:
    """hangproof minus the best baseline on one recall measure, with a paired bootstrap interval.

    The best baseline is chosen once, on the full sample, and kept fixed in every resample.
    """
    best = max(BASELINES, key=lambda tool: -1.0 if recall_by_tool[tool] is None else recall_by_tool[tool])
    positives = [r for r in scored if r["label"] == "vulnerable"]
    ours_hits = [hit(r["tools"]["hangproof"]) for r in positives]
    best_hits = [hit(r["tools"][best]) for r in positives]
    return {"best_baseline": best, **stats.paired_bootstrap(ours_hits, best_hits)}


def summarise(results: list[dict]) -> dict:
    scored = [r for r in results if r["compiles"]]
    tools = {tool: tool_summary(scored, tool) for tool in TOOLS}
    hangs = [r for r in scored if r["measured"]["hangs"]]
    return {
        "regexes": len(results),
        "compile_in_python": len(scored),
        "not_compiling": [r["id"] for r in results if not r["compiles"]],
        "flags_not_expressed": {r["id"]: r["flags_not_expressed"] for r in results if r.get("flags_not_expressed")},
        "advisory_vulnerable": sum(r["label"] == "vulnerable" for r in scored),
        "advisory_safe": sum(r["label"] == "safe" for r in scored),
        "measured_hang": {
            "total": len(hangs),
            "advisory_vulnerable": sum(r["label"] == "vulnerable" for r in hangs),
            "advisory_safe": sum(r["label"] == "safe" for r in hangs),
            "advisory_safe_ids": [r["id"] for r in hangs if r["label"] == "safe"],
            "only_one_tool": {tool: sum(r["measured"]["by"] == [tool] for r in hangs) for tool in TOOLS},
        },
        "tools": tools,
        "hangproof_claims": claims_summary(scored),
        "recall_difference_static": recall_difference(
            scored, {t: tools[t]["static_vs_advisory"]["recall"] for t in TOOLS}, _flagged),
        "recall_difference_proven": recall_difference(
            scored, {t: tools[t]["proven"]["recall_vs_advisory"] for t in TOOLS}, _proven),
    }


def environment(recheck_raw: dict) -> dict:
    recheck_versions = sorted({raw["version"] for raw in recheck_raw.values() if "version" in raw})
    return {
        "python": platform.python_version(),
        "implementation": platform.python_implementation(),
        "platform": platform.platform(),
        "cpu_count": os.cpu_count(),
        "hangproof": hangproof.__version__,
        "regexploit": metadata.version("regexploit"),
        "recheck": recheck_versions,
        "finished_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }


def settings(workers: int) -> dict:
    return {
        "hang_seconds": measure.HANG_SECONDS,
        "cap_chars": measure.CAP_CHARS,
        "kill_seconds": measure.KILL_SECONDS,
        "attacks_measured_per_tool": MAX_ATTACKS_MEASURED,
        "workers": workers,
        "bootstrap_resamples": stats.BOOTSTRAP_RESAMPLES,
        "bootstrap_seed": stats.BOOTSTRAP_SEED,
    }


def print_table(numbers: dict) -> None:
    for name, summary in numbers["datasets"].items():
        if "missing" in summary:
            print(f"{name}: skipped ({summary['missing']})")
            continue
        print(f"\n{name}: {summary['compile_in_python']} regexes compile in Python "
              f"({summary['advisory_vulnerable']} vulnerable, {summary['advisory_safe']} safe as published); "
              f"measured hang on {summary['measured_hang']['total']}")
        print(f"{'tool':12} {'recall':>7} {'prec':>6} {'proven':>7} {'valid':>6} {'med.chars':>10} {'med.s':>8}")
        for tool, t in summary["tools"].items():
            static = t["static_vs_advisory"]
            print(f"{tool:12} {static['recall']!s:>7} {static['precision']!s:>6} "
                  f"{t['proven']['on_advisory_vulnerable']:>7} {t['witness_validity']['rate']!s:>6} "
                  f"{t['median_attack_chars']!s:>10} {t['seconds_per_regex']['median']!s:>8}")
        for kind in ("static", "proven"):
            d = summary[f"recall_difference_{kind}"]
            print(f"recall difference ({kind}) hangproof - {d['best_baseline']}: {d['difference']} "
                  f"[95% CI {d['low']}, {d['high']}] over {d['n']} vulnerable regexes")


def load_selected(names: list[str], only: list[str] | None) -> tuple[list[dict], dict]:
    """Rows of the chosen datasets (optionally only some ids), and the datasets not found."""
    rows, missing = [], {}
    for name in names:
        path = DATASETS[name]
        if path.exists():
            rows += datasets.load(name, path)
        else:
            missing[name] = {"missing": f"{path.relative_to(ROOT)} not found"}
    if only:
        wanted = set(only)
        rows = [row for row in rows if row["id"] in wanted]
    return rows, missing


def dataset_summaries(results: list[dict], names: list[str], missing: dict) -> dict:
    summaries = {}
    for name in names:
        selected = [r for r in results if r["dataset"] == name]
        if name in missing:
            summaries[name] = missing[name]
        elif selected:
            summaries[name] = summarise(selected)
        else:
            summaries[name] = {"missing": "no rows selected"}
    return summaries


def recheck_selfcheck_failures(recheck_raw: dict) -> list[str]:
    return [key for key, raw in recheck_raw.items()
            if raw.get("status") == "vulnerable" and not recheck_tool.attack_matches_string(raw)]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--workers", type=int, default=max(1, (os.cpu_count() or 2) - 1))
    parser.add_argument("--datasets", nargs="+", choices=sorted(DATASETS), default=list(DATASETS),
                        help="which sets to run; leave heldout out while developing (default: both)")
    parser.add_argument("--only", nargs="*", help="regex ids to run (default: all)")
    parser.add_argument("--out", type=Path, default=redact.PUBLIC_PATH,
                        help="public, redacted results; the full ones go to bench/_work/full.json")
    args = parser.parse_args(argv)

    rows, missing = load_selected(args.datasets, args.only)
    recheck_raw = recheck_tool.run_batch(rows)
    results = run_all(rows, recheck_raw, args.workers)
    numbers = {
        "environment": environment(recheck_raw),
        "settings": settings(args.workers),
        "recheck_attack_selfcheck_failures": recheck_selfcheck_failures(recheck_raw),
        "datasets": dataset_summaries(results, args.datasets, missing),
        "regexes": results,
    }
    redact.write_both(numbers, public_path=args.out)
    print_table(numbers)
    return 0


if __name__ == "__main__":
    sys.exit(main())
