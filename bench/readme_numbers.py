"""Print every number the README quotes, read straight from bench/numbers.json.

    python3 -m bench.readme_numbers

Nothing here measures or recomputes a rate: it only reads committed files. bench/numbers.json,
bench/scan_known.json, bench/patch_vs_fix.json, bench/python_only.json and bench/sources_check.json
have their own sections; data/regexes.json splits the "safe as published" rows into published
fixes and project regexes. Every other bench/*.json result file (the fuzzer, the mutation tester
and any study added later) is printed generically, every scalar up to three keys deep, so a new
number reaches this list without a change here.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path

from bench import measure, method_sections, readme_demos
from bench.fragments import NOT_SO, missing, rewrite, table_after

ROOT = Path(__file__).resolve().parent.parent
NUMBERS = ROOT / "bench" / "numbers.json"
DEV_SET = ROOT / "data" / "regexes.json"
SCAN_KNOWN = ROOT / "bench" / "scan_known.json"
PATCH_VS_FIX = ROOT / "bench" / "patch_vs_fix.json"
PYTHON_ONLY = ROOT / "bench" / "python_only.json"
SOURCES_CHECK = ROOT / "bench" / "sources_check.json"
README = ROOT / "README.md"
SUBMISSION = ROOT / "docs" / "SUBMISSION.md"
RESULTS = ROOT / "docs" / "RESULTS.md"
DOCUMENTS = (README, RESULTS)   # README numbers may live in either; the check reads both
# Files with a section of their own; every other bench/*.json is printed by print_other_results.
HANDLED = {NUMBERS.name, SCAN_KNOWN.name, PATCH_VS_FIX.name, PYTHON_ONLY.name, SOURCES_CHECK.name}
GENERIC_DEPTH = 3   # keys like counts.verdicts.safe or by_module.<file>.killed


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


def print_borderline(name: str, results: list[dict]) -> None:
    """Published-vulnerable rows whose proven/not-proven outcome could flip on a rerun."""
    counts = Counter(tool for row in results
                     if row["dataset"] == name and row["label"] == "vulnerable" and row.get("tools")
                     for tool, entry in row["tools"].items() if measure.is_borderline(entry["witness"]))
    print(f"{name}: borderline attacks on published-vulnerable rows (could flip proven on a rerun): "
          + ", ".join(f"{tool} {counts[tool]}" for tool in ("hangproof", "recheck", "regexploit")))


def print_claims(name: str, claims: dict) -> None:
    print(f"{name}: hangproof HANGS_PROVEN claims {claims['hangs_proven_claims']}, "
          f"confirmed by the bench's own measurement {claims['confirmed_by_bench']}; "
          f"unconfirmed: {', '.join(claims['unconfirmed_ids']) or 'none'}")
    if "advisory_verified_fixes" not in claims:
        print(f"{name}: fix rate not in this run (bench/numbers.json predates the fix search)")
        return
    print(f"{name}: verified fix for {claims['advisory_verified_fixes']} of the "
          f"{claims['advisory_hangs_proven_claims']} advisory regexes it proved hang "
          f"(all proven hangs: {claims['verified_fixes']} verified, {claims['exact_fixes']} exact, "
          f"{claims['partial_fixes']} partial, of {claims['hangs_proven_claims']})")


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


def print_python_only() -> None:
    if not PYTHON_ONLY.exists():
        return
    study = json.loads(PYTHON_ONLY.read_text(encoding="utf-8"))
    for part in ("constructs", "dataset_rows"):
        tally = study[part]["tally"]
        print(f"python_only {part}: " + ", ".join(f"{key} {value}" for key, value in tally.items()))


def print_sources_check() -> None:
    check = json.loads(SOURCES_CHECK.read_text(encoding="utf-8"))
    heldout = check["heldout"]
    steps = ", ".join(f"{step} {len(heldout[step])}"
                      for step in ("verbatim", "unescaped", "joined", "not found", "not fetched"))
    print(f"sources_check: dev {check['verified']} of {check['rows']} rows verbatim; "
          f"heldout {heldout['rows']} rows: {steps}")


def scalars(value, prefix: str = "", depth: int = 0):
    """(dotted key, value) for every number, string or boolean at most GENERIC_DEPTH keys down.

    Lists (survivor lists, counterexamples) are skipped: they are evidence, not numbers.
    """
    if isinstance(value, dict) and depth < GENERIC_DEPTH:
        for key, item in value.items():
            yield from scalars(item, f"{prefix}.{key}" if prefix else key, depth + 1)
    elif isinstance(value, (int, float, str, bool)):
        yield prefix, value


def print_other_results() -> None:
    """Every other committed bench result, so a new study's numbers appear without code here."""
    for path in sorted(NUMBERS.parent.glob("*.json")):
        if path.name in HANDLED:
            continue
        document = json.loads(path.read_text(encoding="utf-8"))
        for key, value in scalars(document):
            print(f"{path.stem}: {key} {value}")


# --- README check -------------------------------------------------------------------------------
# Each fragment is README text with its numbers left as fields. readme_facts() fills the fields from
# the committed results, and check_readme() reports every fragment the README no longer contains,
# so a regenerated bench cannot leave a stale number behind (tests/test_bench.py runs it). A
# fragment that states "all" or "none" only renders when the results say so; otherwise it renders
# with a marker that cannot be in the README, and the check fails.
DEV_TABLE = "**Development set**"
HELDOUT_TABLE = "**Held-out set**"
README_FRAGMENTS = (
    # the three facts at the top
    "On {dev_vulnerable} regexes from published ReDoS advisories it proved a hang with a measured "
    "run on {dev_proven_hangproof} (recheck's attacks, replayed in Python, on {dev_proven_recheck})",
    "all {claims_all_confirmed} times it printed HANGS in the bench",
    "On {scan_cases} old PyPI releases",
    "at its exact file and line in {scan_found} and proved all {scan_all_proven} hangs",
    "Of {patch_cases} published patches that replaced the regex, {patch_changed} changed what it "
    "matches; hangproof verified a fix for {patch_fix_verified} of the {patch_cases} "
    "({patch_fix_verified_among_changed} of them among those {patch_changed}), and "
    "{patch_verified_changed_word} of the {patch_fix_verified} changed a single result on "
    "strings it had never seen",
    # development set
    "On the development set it found a fix for {dev_fix_verified} of the {dev_fix_proven} "
    "advisory regexes it proved hang",
    table_after(DEV_TABLE, "| **hangproof** | {dev_hangproof_row} |"),
    table_after(DEV_TABLE, "| recheck 4.6.2 | {dev_recheck_row} |"),
    table_after(DEV_TABLE, "| regexploit 1.0.0 | {dev_regexploit_row} |"),
    table_after(DEV_TABLE, "| safe-regex rule (star height) | {dev_safe_regex_row} |"),
    "hangproof proved a hang on **{dev_proven_hangproof} of {dev_vulnerable}** advisory regexes; "
    "replaying recheck's attacks in Python gave {dev_proven_recheck}",
    "Paired bootstrap of the difference: {dev_proven_difference} of the {dev_vulnerable} "
    "(95% CI {dev_proven_ci})",
    "The static recall difference is {dev_static_difference} (95% CI {dev_static_ci})",
    "{safe_hanging} of the regexes labelled safe ({fixes_hanging} of {fixes_total} published fixes "
    "and {projects_hanging} of {projects_total} regexes from popular Python projects)",
    "hangproof's static verdict has recall {dev_measured_recall} and precision {dev_measured_precision}",
    # held-out set
    table_after(HELDOUT_TABLE, "| **hangproof** | {heldout_hangproof_row} |"),
    table_after(HELDOUT_TABLE, "| recheck 4.6.2 | {heldout_recheck_row} |"),
    table_after(HELDOUT_TABLE, "| regexploit 1.0.0 | {heldout_regexploit_row} |"),
    table_after(HELDOUT_TABLE, "| safe-regex rule (star height) | {heldout_safe_regex_row} |"),
    "hangproof's static recall is {heldout_recall_hangproof} against recheck's "
    "{heldout_recall_recheck} (difference {heldout_static_difference}, 95% CI {heldout_static_ci})",
    "proves {heldout_proven_hangproof} hangs against {heldout_proven_recheck} "
    "(95% CI {heldout_proven_ci}",
    "proves {heldout_proven_regexploit} of {heldout_vulnerable}",
    # claims, real releases, patches, sources
    "All {claims_all_confirmed} times hangproof printed HANGS",
    "It found the advisory regex at its exact file and line in {scan_found}, proved all "
    "{scan_all_proven} hangs with a measured run, and produced a verified fix for {scan_fix_verified}",
    "The {scan_missed} misses",
    "{patch_changed} of {patch_cases} published patches changed what the regex matches",
    "hangproof verified a fix for {patch_fix_verified} of the {patch_cases} "
    "({patch_fix_verified_among_changed} of them among the {patch_changed} whose patch changed the "
    "meaning); on strings it had never seen, {patch_verified_changed} of those {patch_fix_verified} "
    "changed a single result",
    "all {sources_dev} development rows verbatim; {sources_heldout_verbatim} of the "
    "{sources_heldout_rows} held-out rows verbatim and the other {sources_heldout_other}",
    # Python-only study
    "runs {po_cases} constructs whose verdict depends on that",
    "hangproof was right and recheck wrong on {po_ours}",
    "recheck gave no verdict on {po_recheck_silent}",
    "both were right on {po_both}",
    "recheck was right where hangproof was wrong on {po_theirs_word}",
    "hangproof was right for CPython on {po_rows_ours} and recheck on {po_rows_theirs} "
    "({po_rows_both} both wrong)",
    # fuzzer and mutation tester
    "({fuzz_patterns} patterns, {fuzz_attacks} attacks on the {fuzz_safe} called safe, "
    "{fuzz_fix_strings} fresh strings for {fuzz_fixes} verified fixes) found {fuzz_clean}",
    "the analysis alone called {fuzz_false_safe} hanging patterns safe, and the default check, "
    "with its measured sweep, proved all {fuzz_false_safe_all} hang",
    "The latest sample of {mutants} mutants scored {mutation_score} ({mutants_killed} killed)",
)


def _row(tool: dict) -> str:
    static = tool["static_vs_advisory"]
    cells = (f"{static['recall']:.3f}", f"{static['precision']:.3f}",
             str(tool["proven"]["on_advisory_vulnerable"]), str(tool["seconds_per_regex"]["median"]))
    return " | ".join(cells)


def _signed(value: float) -> str:
    return f"+{value}" if value > 0 else str(value)


def _interval(difference: dict) -> str:
    return f"{difference['low']} to {difference['high']}"


def _all(count: int, total: int) -> str:
    """The number, where the README says "all" of it; a marker that fails the check otherwise."""
    return str(total) if count == total else NOT_SO


def _dataset_facts(name: str, summary: dict) -> dict:
    tools = summary["tools"]
    facts = {f"{name}_{tool.replace('-', '_')}_row": _row(tools[tool]) for tool in tools}
    facts.update({
        f"{name}_vulnerable": summary["advisory_vulnerable"],
        **{f"{name}_proven_{tool}": tools[tool]["proven"]["on_advisory_vulnerable"]
           for tool in ("hangproof", "recheck", "regexploit")},
        f"{name}_recall_hangproof": f"{tools['hangproof']['static_vs_advisory']['recall']:.3f}",
        f"{name}_recall_recheck": f"{tools['recheck']['static_vs_advisory']['recall']:.3f}",
        f"{name}_measured_recall": f"{tools['hangproof']['static_vs_measured']['recall']:.3f}",
        f"{name}_measured_precision": f"{tools['hangproof']['static_vs_measured']['precision']:.3f}",
        f"{name}_static_difference": _signed(summary["recall_difference_static"]["difference"]),
        f"{name}_static_ci": _interval(summary["recall_difference_static"]),
        f"{name}_proven_difference": _signed(summary["recall_difference_proven"]["difference"]),
        f"{name}_proven_ci": _interval(summary["recall_difference_proven"]),
    })
    return facts


def readme_facts() -> dict:
    """Every number README_FRAGMENTS uses, as the README prints it."""
    numbers = json.loads(NUMBERS.read_text(encoding="utf-8"))
    facts = {}
    for name in ("dev", "heldout"):
        facts.update(_dataset_facts(name, numbers["datasets"][name]))
    claims = [numbers["datasets"][name]["hangproof_claims"] for name in ("dev", "heldout")]
    claimed = sum(c["hangs_proven_claims"] for c in claims)
    dev_claims = numbers["datasets"]["dev"]["hangproof_claims"]
    facts["dev_fix_verified"] = dev_claims.get("advisory_verified_fixes", NOT_SO)
    facts["dev_fix_proven"] = dev_claims.get("advisory_hangs_proven_claims", NOT_SO)
    facts["claims_all_confirmed"] = _all(sum(c["confirmed_by_bench"] for c in claims), claimed)

    dev_rows = json.loads(DEV_SET.read_text(encoding="utf-8"))
    totals = Counter(r["label_source"] for r in dev_rows if r["label"] == "safe" and r["compiles"])
    hanging = numbers["redacted"]["hanging_by_label_source"]
    facts.update(safe_hanging=sum(hanging.values()),
                 fixes_hanging=hanging.get("advisory-fix", 0), fixes_total=totals["advisory-fix"],
                 projects_hanging=hanging.get("project-source", 0),
                 projects_total=totals["project-source"])

    scan = json.loads(SCAN_KNOWN.read_text(encoding="utf-8"))["summary"]
    facts.update(scan_cases=scan["cases"], scan_found=scan["found_at_right_file_and_line"],
                 scan_all_proven=_all(scan["hang_proven"], scan["found_at_right_file_and_line"]),
                 scan_fix_verified=scan["fix_verified"],
                 scan_missed=scan["cases"] - scan["found_at_right_file_and_line"])

    study = json.loads(PATCH_VS_FIX.read_text(encoding="utf-8"))
    patch = study["summary"]
    # Read from the cases: the advisories with a verified hangproof fix whose published patch
    # changed what the regex matches (the README separates them from the other verified fixes).
    among_changed = sum(case.get("published_patch", {}).get("differ", 0) > 0
                        and bool((case.get("hangproof_fix") or {}).get("verified"))
                        for case in study["cases"])
    changed = patch["hangproof_verified_fix_changes_results_on_these_strings"]
    facts.update(patch_cases=patch["with_published_regex_patch"],
                 patch_changed=patch["patch_changes_results"],
                 patch_fix_verified=patch["hangproof_fix_verified"],
                 patch_verified_changed=changed,
                 patch_fix_verified_among_changed=among_changed,
                 patch_without_regex=(patch["scan_known_cases"]
                                      - patch["with_published_regex_patch"]),
                 patch_verified_changed_word="none" if changed == 0 else str(changed))

    sources = json.loads(SOURCES_CHECK.read_text(encoding="utf-8"))
    heldout = sources["heldout"]
    facts.update(sources_dev=_all(sources["verified"], sources["rows"]),
                 sources_heldout_rows=heldout["rows"],
                 sources_heldout_verbatim=len(heldout["verbatim"]),
                 sources_heldout_other=len(heldout["unescaped"]) + len(heldout["joined"]))
    facts.update(_fuzz_and_mutation_facts())
    facts.update(_python_only_facts())
    return facts


def _fuzz_and_mutation_facts() -> dict:
    counts = json.loads((NUMBERS.parent / "fuzz.json").read_text(encoding="utf-8"))["counts"]
    mutation = json.loads((NUMBERS.parent / "mutation.json").read_text(encoding="utf-8"))
    clean = not (counts["crash"] or counts["nondeterministic"] or counts["false_fix"])
    false_safe = counts["static_false_safe"]
    return {"fuzz_patterns": f"{counts['patterns']:,}",
            "fuzz_attacks": f"{counts['generic_attacks_run']:,}",
            "fuzz_safe": f"{counts['safe_patterns_attacked']:,}",
            "fuzz_fix_strings": f"{counts['fix_strings_compared']:,}",
            "fuzz_fixes": f"{counts['fixes_checked']:,}",
            "fuzz_clean": "no crash, no nondeterminism and no wrong fix" if clean else NOT_SO,
            "fuzz_false_safe": false_safe,
            "fuzz_false_safe_all": false_safe if counts["false_safe_after_sweep"] == 0 else NOT_SO,
            "mutants": mutation["mutants"], "mutation_score": mutation["score"],
            "mutants_killed": mutation["killed"]}


def _python_only_facts() -> dict:
    study = json.loads(PYTHON_ONLY.read_text(encoding="utf-8"))
    constructs, rows = study["constructs"]["tally"], study["dataset_rows"]["tally"]
    theirs = constructs["recheck_right_hangproof_wrong"]
    return {"po_cases": len(study["constructs"]["cases"]),
            "po_ours": constructs["hangproof_right_recheck_wrong"],
            "po_recheck_silent": constructs["recheck_no_verdict"],
            "po_both": constructs["both_right"],
            "po_theirs_word": "none" if theirs == 0 else str(theirs),
            "po_rows_ours": rows["hangproof_right_recheck_wrong"],
            "po_rows_theirs": rows["recheck_right_hangproof_wrong"],
            "po_rows_both": rows["both_wrong"]}


def _all_readme_fragments() -> tuple[tuple, dict]:
    """Every README fragment (results and demo prose) and the facts that fill them."""
    templates = README_FRAGMENTS + readme_demos.PROSE_FRAGMENTS
    return templates, {**readme_facts(), **readme_demos.demo_facts()}


def read_documents() -> dict[Path, str]:
    """The documents that hold README numbers: README.md and, once it exists, docs/RESULTS.md."""
    return {path: path.read_text(encoding="utf-8") for path in DOCUMENTS if path.exists()}


def _in_none(per_document: list[list[str]], everything: list[str]) -> list[str]:
    """The items of everything that every document reported; a sentence may live in any one."""
    if not per_document:
        return everything
    shared = set.intersection(*(set(items) for items in per_document))
    return [item for item in everything if item in shared]


def check_documents(documents: dict) -> list[str]:
    """What the documents get wrong: each fragment, filled in, that none of them contains, and
    each demo file whose code block (in whichever document holds it) differs from the file."""
    templates, facts = _all_readme_fragments()
    rendered = missing(templates, facts, "")
    absent = _in_none([missing(templates, facts, text) for text in documents.values()], rendered)
    stale = readme_demos.stale_blocks(*documents.values())
    return absent + [f"the code block holding {name}" for name in stale]


def write_documents(documents: dict) -> tuple[dict, list[str]]:
    """Each document with its demo blocks copied from the demo files and every fragment's
    numbers rewritten from the results; plus what no document let it write (wording changed,
    or the results do not support the sentence), for a person to fix."""
    templates, facts = _all_readme_fragments()
    written, unwritten, lost = {}, [], []
    for path, text in documents.items():
        text, lost_here = readme_demos.sync_blocks(text)
        written[path], unwritten_here = rewrite(templates, facts, text)
        unwritten.append(unwritten_here)
        lost.append(lost_here)
    anchors = [anchor for anchor, _ in readme_demos.BLOCKS]
    left = _in_none(unwritten, missing(templates, facts, "")) + [
        f"no code block after: {anchor}" for anchor in _in_none(lost, anchors)]
    return written, left


# bench/METHOD.md's numbered sentences outside its generated sections (method_sections.py).
METHOD = method_sections.METHOD
METHOD_FRAGMENTS = (
    "committed run, {fixes_hanging} of the {fixes_total} published fixes and {projects_hanging} "
    "of the {projects_total} project regexes that compile",
    "in the latest run, {heldout_recall_hangproof},",
    "against recheck's {heldout_recall_recheck} every time",
    "The cases are the {scan_cases} real-release cases of bench/scan_known.json. {patch_cases} of "
    "them have a fix commit",
    "other {patch_without_regex}, the dataset records no replacement regex",
    "The table lists all {patch_cases} cases.",
    "For {scan_cases} advisory rows of the datasets whose package is on PyPI",
    "The {scan_missed} misses are all regexes",
)


def check_method(method_text: str) -> list[str]:
    """What METHOD.md gets wrong: stale generated sections and numbered sentences it lacks."""
    return method_sections.stale_sections(method_text) + missing(METHOD_FRAGMENTS, readme_facts(),
                                                                 method_text)


def write_method(method_text: str) -> tuple[str, list[str]]:
    method_text, lost = method_sections.write_sections(method_text)
    method_text, unwritten = rewrite(METHOD_FRAGMENTS, readme_facts(), method_text)
    return method_text, lost + unwritten


# docs/SUBMISSION.md repeats the headline numbers and the README's test-suite size and time. The
# numbers come from the results; the suite phrases are read from the README, which owns them.
SUBMISSION_FRAGMENTS = (
    "On {dev_vulnerable} regexes from published ReDoS advisories it proved {dev_proven_hangproof} "
    "hangs with measured runs, and on {heldout_vulnerable} newer advisories committed before the "
    "engine's first commit, {heldout_proven_hangproof} (re-scored as the tool changed; the first, "
    "clean score is in docs/RESULTS.md)",
    "(about {suite_tests} tests) takes {suite_time}",
    "runs about {quick_tests} of them in {quick_time}",
)
README_SUITE = re.compile(r"about ([\d,]+) tests in (about [^.;]+? on \d+ vCPU)")
README_QUICK = re.compile(r"about ([\d,]+) tests from every test module in (under a minute|about [^.;,]+)")


def readme_suite_facts(readme_text: str) -> dict:
    """The test-suite size and time as the README states them; markers if it no longer does."""
    suite, quick = README_SUITE.search(readme_text), README_QUICK.search(readme_text)
    return {"suite_tests": suite.group(1) if suite else NOT_SO,
            "suite_time": suite.group(2) if suite else NOT_SO,
            "quick_tests": quick.group(1) if quick else NOT_SO,
            "quick_time": quick.group(2) if quick else NOT_SO}


def check_submission(documents: dict, submission_text: str) -> list[str]:
    """The SUBMISSION.md fragments, filled from the results and the README, that it lacks."""
    facts = {**readme_facts(), **readme_suite_facts("\n".join(documents.values()))}
    return missing(SUBMISSION_FRAGMENTS, facts, submission_text)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true",
                        help="only check README.md, docs/RESULTS.md and docs/SUBMISSION.md "
                             "against the results; exit 1 on any mismatch")
    parser.add_argument("--write", action="store_true",
                        help="rewrite the numbers and demo blocks in README.md and docs/RESULTS.md "
                             "from the results and the demo files; exit 1 on anything left unwritten")
    args = parser.parse_args(argv)
    documents = read_documents()
    names = " and ".join(str(path.relative_to(ROOT)) for path in documents)
    if args.write:
        written, unwritten = write_documents(documents)
        written[METHOD], unwritten_method = write_method(METHOD.read_text(encoding="utf-8"))
        unwritten += unwritten_method
        for path, text in written.items():
            path.write_text(text, encoding="utf-8")
        for text in unwritten:
            print(f"not written, fix by hand: {text}")
        print(f"{names} rewritten from the results; {len(unwritten)} item(s) left for a person")
        return 1 if unwritten else 0
    if args.check:
        stale = check_documents(documents) + check_method(METHOD.read_text(encoding="utf-8"))
        missing_in_submission = check_submission(documents, SUBMISSION.read_text(encoding="utf-8"))
        for text in stale:
            print(f"{names}: neither says: {text}" if len(documents) > 1 else f"{names} does not say: {text}")
        for text in missing_in_submission:
            print(f"docs/SUBMISSION.md does not say: {text}")
        print(f"{names}: {len(stale)} mismatch(es); docs/SUBMISSION.md: "
              f"{len(missing_in_submission)} of {len(SUBMISSION_FRAGMENTS)} fragments missing")
        return 1 if stale or missing_in_submission else 0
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
    print_python_only()
    print_sources_check()
    print()
    print_other_results()
    return 0


if __name__ == "__main__":
    sys.exit(main())
