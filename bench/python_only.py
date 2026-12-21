"""Regex constructs on which CPython's re and JavaScript disagree about catastrophic backtracking.

    BENCH_MODULE=bench.python_only bash bench/run.sh     # installs the baselines, writes
                                                       # bench/python_only.json; a few minutes
    python3 -m bench.python_only --table               # the Markdown table for METHOD.md,
                                                       # from the committed JSON (no rerun)

recheck analyses JavaScript semantics by design, and regexploit reads CPython's parse tree but
models only some of it. Every case below is a construct where the two languages' regex engines
differ, each with the source that says how CPython behaves. Each case runs through exactly the
bench's per-regex pipeline (bench.bench.evaluate): the verdict of every tool, every tool's
attack grown and timed in CPython under the case's call mode, and the measured label (did any
attack make re run for 1 s or more).

The second part reads the published-vulnerable rows of the committed bench/numbers.json (both
datasets) and lists those where recheck's or hangproof's answer is wrong for CPython: a flag with
no measured hang, a clear verdict on a regex that hangs, or an attack that does not hang a regex
another tool's attack did hang. Rows labelled safe never appear here (see bench/redact.py).
"""
from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

from bench.verdict import ABSTAIN, CLEAR, FLAGGED

# The run itself (bench.bench, recheck) is imported inside run(): bench.bench needs the
# baselines installed, and markdown_table must work from a clean checkout (readme_numbers uses it).
TOOLS_SHOWN = ("hangproof", "regexploit", "recheck")

ROOT = Path(__file__).resolve().parent.parent
NUMBERS = ROOT / "bench" / "numbers.json"
OUT_PATH = ROOT / "bench" / "python_only.json"

PARSER = "https://github.com/python/cpython/blob/v3.12.8/Lib/re/_parser.py"
RE_DOCS = "https://github.com/python/cpython/blob/v3.12.8/Doc/library/re.rst"
CASEFIX = "https://github.com/python/cpython/blob/v3.12.8/Lib/re/_casefix.py"
JS_CANONICALIZE = "https://tc39.es/ecma262/#sec-runtime-semantics-canonicalize-ch"
JS_PATTERNS = "https://tc39.es/ecma262/#sec-patterns"


@dataclass(frozen=True)
class Case:
    id: str
    pattern: str
    flags: str
    mode: str
    construct: str
    difference: str     # what CPython does that JavaScript does not, or the other way round
    sources: tuple[str, ...]


CASES = (
    Case("class-merge-digit-word", r"^(\d|\w)+$", "", "match",
         "single-character alternatives",
         "sre_parse turns a branch whose arms are all single characters or classes into one "
         "class, so (\\d|\\w)+ runs as [\\d\\w]+ with nothing to backtrack into; JavaScript keeps "
         "the two arms, and a digit matches both",
         (PARSER + "#L491-L506",)),
    Case("class-merge-literal-range", r"^(?:a|[a-c])+$", "", "match",
         "single-character alternatives",
         "a literal and a class are merged into one class the same way",
         (PARSER + "#L491-L506",)),
    Case("class-merge-ignorecase", r"^(a|A)+$", "i", "match",
         "single-character alternatives under IGNORECASE",
         "merged into one case-insensitive class in CPython; under JavaScript's /i both arms "
         "match every a or A",
         (PARSER + "#L491-L506",)),
    Case("scoped-flag-merge", r"^(?i:a|A)+$", "", "match",
         "scoped inline flag",
         "(?i:...) is Python syntax (JavaScript added modifiers only in ES2025); inside it the "
         "arms merge into one class as above",
         (RE_DOCS + "#L358-L375", PARSER + "#L491-L506")),
    Case("kelvin-sign-folding", "^(?:\\u212ab|kb)+$", "i", "match",
         "case folding of the Kelvin sign",
         "with IGNORECASE CPython folds K (U+212A, Kelvin sign) to k, so both arms match \"kb\"; "
         "JavaScript /i without the u flag canonicalizes with toUpperCase, which leaves U+212A "
         "alone, so the arms never overlap",
         (RE_DOCS + "#L772-L776", JS_CANONICALIZE)),
    Case("long-s-folding", "^(?:\\u017ft|st)+$", "i", "match",
         "case folding of the long s",
         "CPython's case-fix table makes \u017f (U+017F) and s equal under IGNORECASE; JavaScript "
         "/i without u does not",
         (CASEFIX, RE_DOCS + "#L772-L776", JS_CANONICALIZE)),
    Case("dotted-capital-i-folding", "^(?:\\u0130x|ix)+$", "i", "match",
         "case folding of the dotted capital I",
         "CPython's IGNORECASE lowers U+0130 to i one character at a time; JavaScript /i "
         "without u compares upper-case forms, and i upper-cases to I, not U+0130",
         (RE_DOCS + "#L772-L776", JS_CANONICALIZE)),
    Case("possessive-nested", r"^(a++)+$", "", "match",
         "possessive quantifier (Python 3.11+)",
         "a++ never gives characters back, so the outer + has one way to split a run; "
         "JavaScript has no possessive quantifiers, so a++ is a syntax error there",
         (RE_DOCS + "#L162-L177", JS_PATTERNS)),
    Case("atomic-group-nested", r"^(?>a+)+$", "", "match",
         "atomic group (Python 3.11+)",
         "(?>...) never gives characters back; JavaScript has no atomic groups",
         (RE_DOCS + "#L390-L405", JS_PATTERNS)),
    Case("possessive-search-restart", r"\s++$", "", "search",
         "possessive quantifier under re.search",
         "a possessive repeat removes backtracking inside one attempt, not re.search's restart "
         "at every later position, so a run of spaces before a non-space stays quadratic",
         (RE_DOCS + "#L162-L177",)),
    Case("prefix-factoring-keeps-ambiguity", r"^(a|a)*$", "", "match",
         "common prefix factored out of a branch",
         "sre_parse moves a shared first item out of the branch, so (a|a)* runs as (a(?:|))*: "
         "the two ways to match one a survive as two empty arms (exponential in both languages; "
         "a tool reading the pattern text sees (a|a), a tool reading sre's tree must count the "
         "empty arms)",
         (PARSER + "#L472-L489",)),
    Case("call-mode-search", r"\s+$", "", "search",
         "the call: re.search",
         "re.search retries at every start, which makes \\s+$ quadratic on spaces followed by a "
         "non-space (the Stack Overflow outage of 2016)",
         ("https://stackstatus.tumblr.com/post/147710624694/outage-postmortem-july-20-2016",)),
    Case("call-mode-match", r"\s+$", "", "match",
         "the call: re.match",
         "the same regex under re.match is tried once, at position 0, and is linear; recheck "
         "gets the sticky flag y, its equivalent",
         (RE_DOCS + "#L1677",)),
)


def case_row(case: Case) -> dict:
    """A case in the shape bench.bench.evaluate takes (a Python regex, not a dataset row)."""
    return {"key": f"python-only/{case.id}", "id": case.id, "dataset": "python-only",
            "label": "synthetic", "pattern": case.pattern, "flags": case.flags,
            "mode": case.mode, "lang": "python"}


def right_about_python(entry: dict, hangs: bool) -> bool | None:
    """Is a tool's static verdict right for CPython? None when it gave none."""
    if entry["status"] == ABSTAIN:
        return None
    return (entry["status"] == FLAGGED) == hangs


def tool_view(entry: dict) -> dict:
    witness = entry["witness"] or {}
    return {"status": entry["status"], "detail": entry["detail"][:160],
            "attack_chars": witness.get("length"), "attack_seconds": witness.get("seconds"),
            "attack_hangs": witness.get("hangs")}


def scored_case(case: Case, result: dict) -> dict:
    hangs = result["measured"]["hangs"]
    return {
        **asdict(case),
        "cpython_hangs": hangs,
        "tools": {name: tool_view(result["tools"][name]) for name in TOOLS_SHOWN},
        "hangproof_right": right_about_python(result["tools"]["hangproof"], hangs),
        "recheck_right": right_about_python(result["tools"]["recheck"], hangs),
        "regexploit_right": right_about_python(result["tools"]["regexploit"], hangs),
    }


def wrong_for_python(row: dict, tool: str) -> str | None:
    """How a tool's answer on a measured dataset row is wrong for CPython, if it is."""
    entry, hangs = row["tools"][tool], row["measured"]["hangs"]
    if entry["status"] == FLAGGED and not hangs:
        return "flagged, but no tool's attack hangs CPython"
    if entry["status"] == CLEAR and hangs:
        return "clear, but another tool's attack hangs CPython"
    if entry["status"] == ABSTAIN and hangs:
        return "no verdict on a regex that hangs CPython"
    if entry["status"] == FLAGGED and hangs and not (entry["witness"] or {}).get("hangs"):
        return "its own attack does not hang CPython"
    return None


def dataset_disagreements() -> list[dict]:
    """Published-vulnerable rows where recheck or hangproof is wrong for CPython."""
    numbers = json.loads(NUMBERS.read_text(encoding="utf-8"))
    rows = []
    for row in numbers["regexes"]:
        if row["label"] != "vulnerable" or not row["compiles"]:
            continue
        recheck, ours = wrong_for_python(row, "recheck"), wrong_for_python(row, "hangproof")
        if recheck or ours:
            rows.append({"id": row["id"], "dataset": row["dataset"], "lang": row["lang"],
                         "mode": row["mode"], "cpython_hangs": row["measured"]["hangs"],
                         "recheck_wrong": recheck, "hangproof_wrong": ours,
                         "tools": {name: tool_view(row["tools"][name])
                                   for name in ("hangproof", "recheck")}})
    return rows


def tally(pairs: list[tuple[bool | None, bool | None]]) -> dict:
    """(hangproof right?, recheck right?) pairs counted four ways, plus abstentions."""
    def count(ours, theirs):
        return sum(1 for a, b in pairs if a is ours and b is theirs)
    return {"hangproof_right_recheck_wrong": count(True, False),
            "recheck_right_hangproof_wrong": count(False, True),
            "both_right": count(True, True), "both_wrong": count(False, False),
            "recheck_no_verdict": sum(1 for _, b in pairs if b is None),
            "hangproof_no_verdict": sum(1 for a, _ in pairs if a is None)}


def dataset_tally(rows: list[dict]) -> dict:
    ours_wrong = [bool(r["hangproof_wrong"]) for r in rows]
    theirs_wrong = [bool(r["recheck_wrong"]) for r in rows]
    pairs = list(zip(ours_wrong, theirs_wrong))
    return {"rows": len(rows),
            "hangproof_right_recheck_wrong": pairs.count((False, True)),
            "recheck_right_hangproof_wrong": pairs.count((True, False)),
            "both_wrong": pairs.count((True, True))}


def cell(tool: dict) -> str:
    """One tool's verdict and, when it offered one, what its attack did in CPython."""
    if tool["attack_chars"] is None:
        return tool["status"]
    outcome = "hangs" if tool["attack_hangs"] else "no hang"
    return f"{tool['status']}; attack {outcome} ({tool['attack_seconds']} s at {tool['attack_chars']} chars)"


def ascii_text(pattern: str) -> str:
    """The pattern as written in a Python raw string, non-ASCII characters as \\uXXXX escapes."""
    return "".join(char if char.isascii() else f"\\u{ord(char):04x}" for char in pattern)


def markdown_table(report: dict) -> str:
    lines = ["| construct | pattern | flags | call | hangs CPython | hangproof | recheck | regexploit |",
             "|---|---|---|---|---|---|---|---|"]
    for case in report["constructs"]["cases"]:
        tools = case["tools"]
        pattern = ascii_text(case["pattern"]).replace("|", "\\|")
        lines.append(f"| {case['construct']} | `{pattern}` | {case['flags'] or '-'} | "
                     f"re.{case['mode']} | {'yes' if case['cpython_hangs'] else 'no'} | "
                     f"{cell(tools['hangproof'])} | {cell(tools['recheck'])} | "
                     f"{tools['regexploit']['status']} |")
    return "\n".join(lines)


def run() -> dict:
    from bench import bench as pipeline
    from bench.baselines import recheck_tool

    rows = [case_row(case) for case in CASES]
    recheck_raw = recheck_tool.run_batch(rows)
    results = {r["id"]: r for r in pipeline.run_all(rows, recheck_raw, workers=2)}
    cases = [scored_case(case, results[case.id]) for case in CASES]
    disagreements = dataset_disagreements()
    report = {
        "constructs": {"cases": cases,
                       "tally": tally([(c["hangproof_right"], c["recheck_right"]) for c in cases])},
        "dataset_rows": {"rows": disagreements, "tally": dataset_tally(disagreements)},
    }
    OUT_PATH.write_text(json.dumps(report, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--table", action="store_true",
                        help="print the Markdown table from bench/python_only.json; runs nothing")
    args = parser.parse_args(argv)
    report = json.loads(OUT_PATH.read_text(encoding="utf-8")) if args.table else run()
    print(json.dumps({"constructs": report["constructs"]["tally"],
                      "dataset_rows": report["dataset_rows"]["tally"]}, indent=1))
    print(markdown_table(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
