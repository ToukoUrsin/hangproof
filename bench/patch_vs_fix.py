"""Maintainers' published patches against hangproof's own fixes, on real ReDoS cases.

    python3 -m bench.patch_vs_fix              # writes bench/patch_vs_fix.json; a few minutes
    python3 -m bench.patch_vs_fix --republish  # the public file again, from bench/_work

The cases are those of bench/scan_known.json (advisory regexes shipped in a PyPI release) whose
fix commit replaced the regex with another one: the "-fixed" row of data/regexes.json. Each regex
runs with its own flags under the original's call mode. For each case:

(a) Does the published patch give the same result as the original, match or no match and the
    span, on the same strings? The strings are seeded samples from hangproof.generate of both
    patterns plus the original's attack at small sizes. The seed differs from the one hangproof's
    own fixer uses, so (c) is checked on strings its verifier never saw.
(b) Is the patch fast on the attack that hung the original, at the length that hung it? Fast
    means under 10 ms, the bar hangproof sets its own fixes.
(c) hangproof's own fix of the original: is there one, did hangproof verify it, is it fast on
    the same attack, and does it give the same results on the same strings as in (a)?

A patch that can itself still be made to hang may be an unreported problem in a release people
run, and the cases are a public, enumerable set, so leaving such cases out would name them by
elimination. The public bench/patch_vs_fix.json therefore lists every case and says nothing
about whether a patch can itself be made to hang: not per case, not as a count. That finding
(hangproof's verdict on each patch) goes only to the gitignored bench/_work/patch_vs_fix_full.json.
For the same reason part (b), the patch timed on the original's attack, is kept private: per
case and as a count.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

from bench import datasets, measure

ROOT = Path(__file__).resolve().parent.parent
SCAN_KNOWN = ROOT / "bench" / "scan_known.json"
DEV_SET = ROOT / "data" / "regexes.json"
OUT_PATH = ROOT / "bench" / "patch_vs_fix.json"
FULL_PATH = ROOT / "bench" / "_work" / "patch_vs_fix_full.json"

FAST_SECONDS = 0.010
SAMPLES_OF_ORIGINAL = 2000
SAMPLES_OF_OTHER = 500
SMALL_ATTACK_PUMPS = 8
SEED = "patch-vs-fix"
CASE_LIMIT_SECONDS = 600


def outcome(compiled: re.Pattern, mode: str, text: str) -> tuple[int, int] | None:
    """What the call returns that a caller can observe without groups: no match, or the span."""
    found = getattr(compiled, mode)(text)
    return None if found is None else found.span()


def compare(original: re.Pattern, other: re.Pattern, mode: str, strings: list[str]) -> dict:
    """How often other disagrees with original, and the shortest string where it does."""
    differing = [text for text in strings if outcome(original, mode, text) != outcome(other, mode, text)]
    if not differing:
        return {"strings": len(strings), "differ": 0}
    example = min(differing, key=lambda text: (len(text), text))
    return {"strings": len(strings), "differ": len(differing), "example": example,
            "original_gives": outcome(original, mode, example),
            "other_gives": outcome(other, mode, example)}


def comparison_strings(original: dict, other_patterns: list[tuple[str, int]], result) -> list[str]:
    """Seeded samples of the original and of each other pattern, plus small attacks."""
    from hangproof.generate import sample

    flags = datasets.flag_bits(original["flags"])
    strings = sample(original["pattern"], flags, SAMPLES_OF_ORIGINAL, SEED, result.pumps)
    for pattern, other_flags in other_patterns:
        strings += sample(pattern, other_flags, SAMPLES_OF_OTHER, SEED)
    for pump in result.pumps[:1]:
        strings += [pump.attack(n) for n in range(1, SMALL_ATTACK_PUMPS + 1)]
    return list(dict.fromkeys(strings))


def hanging_attack(result) -> str | None:
    """The attack string at the length at which hangproof's proof hung the original."""
    if result.proof is None or not result.proof.proven or not result.pumps:
        return None
    pump = result.pumps[0]
    hung_length = result.proof.curve[-1][0]
    n = (hung_length - len(pump.prefix) - len(pump.suffix)) // max(1, len(pump.pump))
    return pump.attack(n)


def time_on(pattern: str, flags: int, mode: str, attack: str) -> dict:
    timing = measure.time_call(pattern, flags, mode, attack)
    return {"seconds": round(timing.seconds, 6), "killed": timing.killed,
            "fast": not timing.killed and timing.seconds < FAST_SECONDS}


def study_case(case_id: str) -> dict:
    """Everything (a), (b) and (c) measure for one case; runs in its own process."""
    from hangproof.api import check
    from hangproof.model import Verdict

    rows = {row["id"]: row for row in json.loads(DEV_SET.read_text(encoding="utf-8"))}
    original, patch = rows[case_id], rows[case_id + "-fixed"]
    mode = original["mode"]
    flags, patch_flags = datasets.flag_bits(original["flags"]), datasets.flag_bits(patch["flags"])
    result = check(original["pattern"], flags, mode, prove=True, fix=True)
    patch_verdict = check(patch["pattern"], patch_flags, mode, prove=True, fix=False).verdict
    others = [(patch["pattern"], patch_flags)]
    if result.fix is not None:
        others.append((result.fix.pattern, flags))
    strings = comparison_strings(original, others, result)
    original_compiled = re.compile(original["pattern"], flags)
    attack = hanging_attack(result)

    published = compare(original_compiled, re.compile(patch["pattern"], patch_flags), mode, strings)
    if attack is not None:
        published["on_attack"] = time_on(patch["pattern"], patch_flags, mode, attack)
    ours = None
    if result.fix is not None:
        ours = compare(original_compiled, re.compile(result.fix.pattern, flags), mode, strings)
        ours.update(pattern=result.fix.pattern, how=result.fix.how, verified=result.fix.verified,
                    residual=result.fix.residual)
        if attack is not None:
            ours["on_attack"] = time_on(result.fix.pattern, flags, mode, attack)
    return {
        "id": case_id,
        "advisory_url": original["advisory_url"],
        "mode": mode,
        "original": original["pattern"],
        "original_verdict": result.verdict.value,
        "attack_chars": None if attack is None else len(attack),
        "patch_hangs": patch_verdict == Verdict.HANGS_PROVEN,
        "published_patch": {"pattern": patch["pattern"], **published},
        "hangproof_fix": ours,
    }


def run_case(case_id: str) -> dict:
    """study_case in a child process, so that a runaway match on a sample cannot stall the study."""
    try:
        done = subprocess.run([sys.executable, "-m", "bench.patch_vs_fix", "--case", case_id],
                              capture_output=True, text=True, timeout=CASE_LIMIT_SECONDS,
                              cwd=ROOT, check=True)
    except (subprocess.TimeoutExpired, subprocess.CalledProcessError) as error:
        return {"id": case_id, "error": f"{type(error).__name__}"}
    return json.loads(done.stdout)


def _share(count: int, total: int) -> float | None:
    return round(count / total, 3) if total else None


def summarise(cases: list[dict], total_cases: int) -> dict:
    """Aggregates over every studied case; nothing here says whether a patch itself hangs."""
    studied = [c for c in cases if "error" not in c]
    attacked = [c for c in studied if "on_attack" in c["published_patch"]]
    fixes = [c["hangproof_fix"] for c in studied if c["hangproof_fix"]]
    fixes_attacked = [f for f in fixes if "on_attack" in f]
    changes = sum(c["published_patch"]["differ"] > 0 for c in studied)
    return {
        "scan_known_cases": total_cases,
        "with_published_regex_patch": len(cases),
        "errors": len(cases) - len(studied),
        "patch_changes_results": changes,
        "patch_changes_results_share": _share(changes, len(studied)),
        "patch_fast_on_original_attack": sum(c["published_patch"]["on_attack"]["fast"] for c in attacked),
        "original_attack_measured": len(attacked),
        "hangproof_fix_found": len(fixes),
        "hangproof_fix_verified": sum(f["verified"] for f in fixes),
        "hangproof_fix_changes_results_on_these_strings": sum(f["differ"] > 0 for f in fixes),
        "hangproof_verified_fix_changes_results_on_these_strings": sum(
            f["verified"] and f["differ"] > 0 for f in fixes),
        "hangproof_fix_fast_on_original_attack": sum(f["on_attack"]["fast"] for f in fixes_attacked),
        "hangproof_fix_attack_measured": len(fixes_attacked),
    }


# Part (b) stays private: a published patch that is slow on its own advisory's attack is an
# unreported problem, and any public trace of (b), per case or as a count, would point at it.
PRIVATE_SUMMARY_KEYS = ("patch_fast_on_original_attack", "original_attack_measured")


def public_case(case: dict) -> dict:
    """A case as the public file shows it: no verdict on the patch itself, no timing of it."""
    public = {key: value for key, value in case.items() if key != "patch_hangs"}
    if "published_patch" in public:
        public["published_patch"] = {key: value for key, value in public["published_patch"].items()
                                     if key != "on_attack"}
    return public


def public_report(full: dict) -> dict:
    summary = {key: value for key, value in full["summary"].items() if key not in PRIVATE_SUMMARY_KEYS}
    return {**full, "summary": summary, "cases": [public_case(case) for case in full["cases"]]}


def write_json(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--case", help="study one case and print its JSON (used internally)")
    parser.add_argument("--republish", action="store_true",
                        help="rewrite the public file from bench/_work/patch_vs_fix_full.json")
    args = parser.parse_args(argv)
    if args.case:
        print(json.dumps(study_case(args.case), ensure_ascii=False))
        return 0
    if args.republish:
        full = json.loads(FULL_PATH.read_text(encoding="utf-8"))
    else:
        full = study_all()
        write_json(FULL_PATH, full)
    public = public_report(full)
    write_json(OUT_PATH, public)
    print(json.dumps(public["summary"], indent=1))
    return 0


def study_all() -> dict:
    rows = {row["id"] for row in json.loads(DEV_SET.read_text(encoding="utf-8"))}
    scan_cases = [case["id"] for case in json.loads(SCAN_KNOWN.read_text(encoding="utf-8"))["cases"]]
    cases = []
    for case_id in (case_id for case_id in scan_cases if case_id + "-fixed" in rows):
        cases.append(run_case(case_id))
        print(f"studied {case_id}", file=sys.stderr, flush=True)
    return {"summary": summarise(cases, len(scan_cases)), "fast_seconds": FAST_SECONDS,
            "seed": SEED, "cases": cases}


if __name__ == "__main__":
    sys.exit(main())
