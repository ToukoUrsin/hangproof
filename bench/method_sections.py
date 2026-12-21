"""The sections of bench/METHOD.md that state numbers from a run, generated from the committed results.

A generated section sits between two markers in METHOD.md:

    <!-- generated: NAME (python3 -m bench.readme_numbers --write) -->
    ...
    <!-- end generated: NAME -->

python3 -m bench.readme_numbers --write replaces each section's text with SECTIONS[NAME]();
--check fails when a section differs from what the results say, or when its markers are gone.
Everything here reads committed files only, and names only published-vulnerable regexes:
safe-labelled rows appear as counts (see bench/redact.py).
"""
from __future__ import annotations

import json
import re
import textwrap
from pathlib import Path

from bench import measure
from bench.python_only import markdown_table

ROOT = Path(__file__).resolve().parent.parent
METHOD = ROOT / "bench" / "METHOD.md"
NUMBERS = ROOT / "bench" / "numbers.json"
SCAN_KNOWN = ROOT / "bench" / "scan_known.json"
PATCH_VS_FIX = ROOT / "bench" / "patch_vs_fix.json"
PYTHON_ONLY = ROOT / "bench" / "python_only.json"
SOURCES_CHECK = ROOT / "bench" / "sources_check.json"
MARKER = re.compile(r"<!-- generated: ([\w-]+) \(python3 -m bench.readme_numbers --write\) -->\n"
                    r"(.*?)<!-- end generated: \1 -->", re.DOTALL)


def _load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _vulnerable_rows(numbers: dict, dataset: str) -> list[dict]:
    return [r for r in numbers["regexes"]
            if r["dataset"] == dataset and r["label"] == "vulnerable" and r.get("tools")]


# --- noise ---------------------------------------------------------------------------------------

def noise() -> str:
    numbers = _load(NUMBERS)
    counts = {}
    for dataset in ("dev", "heldout"):
        for tool in ("hangproof", "recheck"):
            counts[dataset, tool] = sum(measure.is_borderline(row["tools"][tool]["witness"])
                                        for row in _vulnerable_rows(numbers, dataset))
    dev = numbers["datasets"]["dev"]["advisory_vulnerable"]
    heldout = numbers["datasets"]["heldout"]["advisory_vulnerable"]
    return (
        "- **Run-to-run noise in the headline counts.** An independent rerun of an earlier version differed\n"
        "  from our run by one row in each of four counts: hangproof's and recheck's proven hangs on\n"
        "  the development set, one recheck static verdict, and one confirmed HANGS claim. That is the\n"
        "  size the timing noise predicts. An outcome can only flip when an attack was timed at the\n"
        "  last size the 100,000-character cap allows and landed within a factor of two of the 1 s\n"
        "  line: 1-2 s if it hung, 0.5-1 s if it did not (an earlier size that falls short is simply\n"
        f"  grown again). In the committed run, {counts['dev', 'hangproof']} of hangproof's and "
        f"{counts['dev', 'recheck']} of recheck's attacks on the\n"
        f"  {dev} published-vulnerable development rows are in that band, and "
        f"{counts['heldout', 'hangproof']} and {counts['heldout', 'recheck']} on the {heldout}\n"
        "  held-out ones (python3 -m bench.readme_numbers prints these counts). recheck's static\n"
        "  verdict can also change when its 10 s timeout fires under load. Differences of a row or\n"
        "  two between runs are noise, not a change in the tool.\n"
    )


# --- sources --------------------------------------------------------------------------------------

def sources() -> str:
    check = _load(SOURCES_CHECK)
    heldout = check["heldout"]
    return (
        f"Committed check ({check['checked_utc']}): of {heldout['rows']} held-out rows, "
        f"{len(heldout['verbatim'])} verbatim, {len(heldout['unescaped'])} after unescaping, "
        f"{len(heldout['joined'])} only after joining (listed in bench/sources_check.json), "
        f"{len(heldout['not found'])} not found; and {check['verified']} of {check['rows']} "
        "development rows with every literal verbatim.\n"
    )


# --- python-only ----------------------------------------------------------------------------------

def python_only() -> str:
    return markdown_table(_load(PYTHON_ONLY)) + "\n"


# --- patch study ----------------------------------------------------------------------------------

def _ms(timing: dict | None) -> str:
    if timing is None:
        return "n/a"
    if timing["killed"]:
        return ">5 s"
    milliseconds = timing["seconds"] * 1000
    return "<0.01 ms" if milliseconds < 0.01 else f"{milliseconds:.2f} ms"


def _cell(value) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).replace("|", "\\|")


def _residual(text: str) -> str:
    """The residual's first clause: "safe", "exponential" or "polynomial, degree k"."""
    return text.split(";")[0].split(" (")[0].removeprefix("static: ")


def _patch_row(case: dict) -> str:
    patch, fix = case["published_patch"], case["hangproof_fix"]
    if patch["differ"]:
        differs = (f"{patch['differ']}/{patch['strings']}, e.g. {_cell(patch['example'])}: "
                   f"{_cell(patch['original_gives'])} → {_cell(patch['other_gives'])}")
    else:
        differs = f"0/{patch['strings']}"
    if fix is None:
        ours = ("none found" if case["original_verdict"] == "hangs-proven"
                else f"none (original {case['original_verdict']})")
    else:
        ours = (f"{'verified' if fix['verified'] else 'unverified'}; differs {fix['differ']}/"
                f"{fix['strings']}; {_ms(fix.get('on_attack'))}; residual: {_residual(fix['residual'])}")
    chars = case["attack_chars"] if case["attack_chars"] is not None else "n/a"
    return f"| {case['id']} | {case['mode']} | {chars} | {differs} | {ours} |"


def patch_study() -> str:
    study = _load(PATCH_VS_FIX)
    s = study["summary"]
    lines = [
        "| | count |", "|---|---|",
        f"| cases with a published regex patch | {s['with_published_regex_patch']} |",
        "| published patch changes what is matched (match or span) on some test string | "
        f"{s['patch_changes_results']} ({round(s['patch_changes_results_share'] * 100)}%) |",
        f"| hangproof fix found / verified by hangproof | {s['hangproof_fix_found']} / "
        f"{s['hangproof_fix_verified']} |",
        "| hangproof verified fix that changes results on the bench's own strings | "
        f"{s['hangproof_verified_fix_changes_results_on_these_strings']} |",
        "| hangproof fix (verified or not) that changes results on the bench's strings | "
        f"{s['hangproof_fix_changes_results_on_these_strings']} |",
        f"| hangproof fix fast on the original's attack | {s['hangproof_fix_fast_on_original_attack']} "
        f"of {s['hangproof_fix_attack_measured']} |",
        "",
        "| case | mode | attack chars | patch differs from original (strings), example: "
        "original → patch | hangproof's fix |",
        "|---|---|---|---|---|",
    ]
    lines += [_patch_row(case) for case in study["cases"] if "error" not in case]
    return "\n".join(lines) + "\n"


# --- where hangproof fails --------------------------------------------------------------------------

def _failure_counts(numbers: dict, dataset: str) -> dict:
    """Counts over every row (aggregates), names over the published-vulnerable rows only."""
    summary = numbers["datasets"][dataset]
    ours = summary["tools"]["hangproof"]
    measured = ours["static_vs_measured"]
    rows = _vulnerable_rows(numbers, dataset)

    def named(test):
        return [r["id"] for r in rows if test(r["tools"]["hangproof"], r["measured"]["hangs"])]

    return {
        "compile": summary["compile_in_python"],
        "clear_but_hangs": (len(ours["clear_but_measured_hang"])
                            + ours.get("clear_but_measured_hang_withheld", 0)),
        # a hanging own attack implies a flag, so flagged-and-hangs minus proven is "too weak"
        "weak": measured["tp"] - ours["proven"]["total"],
        "flagged_no_hang": measured["fp"],
        "flagged_no_hang_named": named(lambda tool, hangs: tool["status"] == "flagged" and not hangs),
        "abstained": measured["abstain_on_positive"] + measured["abstain_on_negative"],
        "abstained_named": named(lambda tool, hangs: tool["status"] == "abstain"),
        "vulnerable_clear_no_hang": named(lambda tool, hangs: tool["status"] == "clear" and not hangs),
        "claims": summary["hangproof_claims"],
    }



def _bullet(text: str) -> str:
    return _fill(text, initial_indent="- ", subsequent_indent="  ")


def _fill(text: str, **indent) -> str:
    """Wrapped at 100 columns; ids are never split at their hyphens."""
    return textwrap.fill(text, width=100, break_on_hyphens=False, break_long_words=False, **indent)


def _of_which(total: int, named: list[str]) -> str:
    """Who they are: published-vulnerable ones by name, safe-labelled ones only as a count."""
    unnamed = total - len(named)
    if not named:
        if total == 1:
            return "It is labelled safe and not named."
        return f"All {total} are labelled safe and not named." if total else ""
    rest = f" The other {unnamed} are labelled safe and not named." if unnamed else ""
    return f"Published as vulnerable: {', '.join(named)}.{rest}"


def where_fails() -> str:
    numbers = _load(NUMBERS)
    dev, heldout = _failure_counts(numbers, "dev"), _failure_counts(numbers, "heldout")
    clear_no_hang = dev["vulnerable_clear_no_hang"]
    lines = [
        _fill(
            "These come from the committed bench/numbers.json (run finished "
            f"{numbers['environment']['finished_utc']}, both datasets). Each count can be rebuilt "
            "from that file: per tool, clear_but_measured_hang (plus its _withheld count); "
            "static_vs_measured (fp: flagged, but no tool's attack hung it); the abstentions; and "
            "hangproof_claims. Published-vulnerable regexes are named; safe-labelled rows enter only "
            "as counts, and their details are in the gitignored bench/_work/full.json."),
        "",
        f"**Development set ({dev['compile']} regexes that compile):**",
        "",
        _bullet(f"**Said clear, but another tool's attack hangs CPython: {dev['clear_but_hangs']}.**"),
        _bullet(f"**Flagged, but its own attack is too weak: {dev['weak']}** (some tool's attack "
                "hung the regex, hangproof's own did not)."),
        _bullet("**Flagged, and no tool's attack of at most 100,000 characters reaches 1 s: "
                f"{dev['flagged_no_hang']}.** "
                + _of_which(dev["flagged_no_hang"], dev["flagged_no_hang_named"])
                + " These stay CAN_HANG and never become HANGS_PROVEN."),
        _bullet("**Published as vulnerable, called clear, and no tool's attack hangs: "
                f"{len(clear_no_hang)}**" + (f" ({', '.join(clear_no_hang)})" if clear_no_hang else "")
                + ". For these the advisory label (vulnerable) and the measured label (no hang) "
                "disagree."),
        _bullet(f"**Abstains: {dev['abstained']}.** "
                + _of_which(dev["abstained"], dev["abstained_named"])
                + " An abstention (a backreference, or the analysis budget) counts as a miss in "
                "recall, never as safe."),
        _bullet(f"**Its own proof claims:** {dev['claims']['confirmed_by_bench']} of "
                f"{dev['claims']['hangs_proven_claims']} HANGS_PROVEN claims confirmed by the bench."),
        "",
        _fill(
            "The analysis budget counts units of work (states explored, characters simulated), not "
            "seconds, so every call stops at the same point on any machine. A separate 10-second "
            "safety net, which counts CPU time, remains; when it fires, the verdict says so "
            "(\"analysis stopped by the time safety net\") instead of \"analysis budget exceeded\"."),
        "",
        f"**Held-out set ({heldout['compile']} regexes, aggregate counts only):**",
        "",
        "| failure | count |",
        "|---|---|",
        f"| said clear, but another tool's attack hangs | {heldout['clear_but_hangs']} |",
        f"| flagged, but its own attack too weak | {heldout['weak']} |",
        f"| flagged, no tool's attack hangs | {heldout['flagged_no_hang']} |",
        "| published vulnerable, called clear, no tool's attack hangs | "
        f"{len(heldout['vulnerable_clear_no_hang'])} |",
        f"| abstained | {heldout['abstained']} |",
        f"| HANGS_PROVEN claims confirmed by the bench | {heldout['claims']['confirmed_by_bench']} "
        f"of {heldout['claims']['hangs_proven_claims']} |",
    ]
    return "\n".join(lines) + "\n"


# --- real releases ----------------------------------------------------------------------------------

def scan_known() -> str:
    scan = _load(SCAN_KNOWN)
    s = scan["summary"]
    return "\n".join([
        f"Committed run (bench/scan_known.json, CPython {scan['python']}, proof budget "
        f"{scan['proof_budget_s']:g} s):",
        "",
        "| | count |", "|---|---|",
        f"| advisory rows | {s['cases']} |",
        "| advisory regex present in the vulnerable release's files | "
        f"{s['advisory_literal_in_vulnerable_release']} |",
        f"| regex found at its file and line | {s['found_at_right_file_and_line']} |",
        "| ...whose real call mode is among the modes the scan inferred | "
        f"{s['dataset_mode_among_inferred_modes']} |",
        f"| ...flagged can-hang | {s['flagged_can_hang']} |",
        f"| ...proven by a measured run of 1 s or more | {s['hang_proven']} |",
        f"| ...with a verified fix | {s['fix_verified']} |",
        "| patched releases where the advisory regex is gone | "
        f"{s['patched_release_without_advisory_pattern']} |",
    ]) + "\n"


SECTIONS = {
    "noise": noise,
    "sources": sources,
    "python-only": python_only,
    "patch-study": patch_study,
    "where-fails": where_fails,
    "scan-known": scan_known,
}


def stale_sections(text: str) -> list[str]:
    """Each generated section whose markers are missing or whose text differs from the results."""
    found = {match.group(1): match.group(2) for match in MARKER.finditer(text)}
    return [f"bench/METHOD.md section {name}" for name, render in SECTIONS.items()
            if found.get(name) != render()]


def write_sections(text: str) -> tuple[str, list[str]]:
    """METHOD.md with every generated section rendered afresh; the sections it has no markers for."""
    found = set()

    def replace(match):
        name = match.group(1)
        if name not in SECTIONS:
            return match.group(0)
        found.add(name)
        start, end = match.start(2) - match.start(), match.end(2) - match.start()
        return match.group(0)[:start] + SECTIONS[name]() + match.group(0)[end:]

    text = MARKER.sub(replace, text)
    return text, [f"bench/METHOD.md has no markers for section {name}"
                  for name in SECTIONS if name not in found]
