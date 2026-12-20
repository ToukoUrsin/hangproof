"""Run ``hangproof scan`` on real, old package releases that have a published ReDoS advisory.

For each advisory regex in data/regexes.json or data/heldout.json whose package is on PyPI, this
downloads the newest release the advisory calls vulnerable and the first release it calls
patched, unpacks both (nothing is installed or imported), and runs

    python3 -m hangproof scan <unpacked release> --json --no-prove

It then checks, against ground truth found independently (the advisory regex's literal text,
searched for in the unpacked files), whether the scan reported that regex at the right file and
line, which call mode it inferred, and its verdict; then it measures and fixes that one regex
with hangproof's full check, and looks for the regex in the patched release.

Run from the repository root, with network access to pypi.org (inside a sandbox):

    python3 -m bench.scan_known [--workers N] [--only ID ...]

Writes bench/scan_known.json and prints a table. Other regexes the scan flags in these packages
are counted, never named: a count is not a claim of a new vulnerability. See bench/METHOD.md.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

from hangproof import api
from hangproof.__main__ import EXIT_CAN_HANG, EXIT_HANGS, EXIT_SAFE, EXIT_UNKNOWN

ROOT = Path(__file__).resolve().parent.parent
# Outside the checkout: the unpacked releases are untrusted, large and never part of the result.
WORK = Path(tempfile.gettempdir()) / "hangproof-scan-known"
OUT = ROOT / "bench" / "scan_known.json"
DATASETS = (ROOT / "data" / "regexes.json", ROOT / "data" / "heldout.json")

# A skipped call starts at most this many lines before the literal it was given:
# ``X = re.compile(\n    r"..."``; used only to explain a miss.
MAX_CALL_TO_LITERAL_LINES = 10
# The longest gap (comments, quotes, a line break) between two adjacent literals of one regex.
MAX_PIECE_GAP = 400
SCAN_TIMEOUT_S = 1800
# The same budget the CLI uses by default, so "proven" means what it means for a user.
PROOF_BUDGET_S = 1.0
FLAG_LETTERS = {"i": re.IGNORECASE, "m": re.MULTILINE, "s": re.DOTALL, "x": re.VERBOSE,
                "a": re.ASCII}


@dataclass(frozen=True)
class Case:
    """One advisory regex and the PyPI releases that bracket its fix.

    The bounds are the advisory's own (GitHub advisory database, vulnerable_version_range and
    first_patched_version, read 2026-12-19). vulnerable pins a release where the newest one
    below the patch is not a final release.
    """
    row_id: str
    project: str
    patched: str
    lowest_vulnerable: str = "0"
    vulnerable: str | None = None


CASES = (
    Case("setuptools-cve-2022-40897", "setuptools", "65.5.1"),
    Case("black-cve-2024-21503", "black", "24.3.0"),
    Case("configobj-cve-2023-26112", "configobj", "5.0.9"),
    Case("gitpython-actor-epoch", "GitPython", "3.2.0"),
    Case("gitpython-name-email-cve-2026-87819", "GitPython", "3.1.60"),
    Case("nltk-cardinal-number-cve-2021-3842", "nltk", "3.6.6"),
    Case("nltk-comparative-keyword-cve-2021-3828", "nltk", "3.6.4"),
    Case("nltk-casual-email-cve-2026-72818", "nltk", "3.10.1"),
    Case("nltk-pl196x-para-cve-2026-81725", "nltk", "3.10.3"),
    Case("transformers-nougat-cve-2024-12720", "transformers", "4.48.0"),
    # 4.52.0 already carries the fix (the old regex survives only in a comment there).
    Case("transformers-donut-cve-2025-3933", "transformers", "4.52.1", vulnerable="4.51.3"),
    Case("pymdown-fig-num-cve-2025-68142", "pymdown-extensions", "10.16.1"),
    Case("django-wiki-macro-cve-2024-28865", "wiki", "0.10.1"),
    Case("eth-account-type-regex-cve-2022-1930", "eth-account", "0.5.9"),
    Case("markdown2-emacs-vars-cve-2021-26813", "markdown2", "2.4.0", "1.0.1.18"),
    Case("mechanize-basic-auth-realm-cve-2021-32837", "mechanize", "0.4.6"),
    Case("snowflake-put-sql-re-cve-2022-42965", "snowflake-connector-python", "2.8.2"),
    Case("snowflake-get-sql-re-cve-2022-42965", "snowflake-connector-python", "2.8.2"),
    Case("cleo-table-cell-tag-cve-2022-42966", "cleo", "2.0.0", "1.0.0a1", vulnerable="1.0.0a5"),
    Case("flask-restx-email-regex-cve-2021-32838", "flask-restx", "0.5.1"),
    # 0.38.0 already rewrote the regex; the dataset's literal is from 0.37.1.
    Case("wheel-filename-regex-cve-2022-40898", "wheel", "0.38.1", vulnerable="0.37.1"),
    Case("mako-lexer-tag-start-cve-2022-40023", "Mako", "1.2.2"),
    Case("python-ldap-schema-tokenizer-cve-2021-46823", "python-ldap", "3.4.0"),
    Case("bleach-sanitize-css-gauntlet-cve-2020-6817", "bleach", "3.1.4"),
    Case("sqlparse-cve-2023-30608", "sqlparse", "0.4.4", "0.1.15"),
    Case("pygments-archetype-float-cve-2021-27291", "Pygments", "2.7.4", "1.1"),
    Case("django-truncator-words-cve-2024-27351", "Django", "5.0.3", "5.0"),
    Case("wagtail-cve-2024-39317", "wagtail", "6.1.3", "6.1"),
    Case("python-semver-last-number-cve-2026-140095", "semver", "3.1.3"),
    Case("embedchain-json-url-cve-2024-23732", "embedchain", "0.1.57"),
    Case("opentelemetry-tracestate-cve-2026-114603", "opentelemetry-api", "1.45.1"),
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--workers", type=int, default=os.cpu_count() or 2)
    parser.add_argument("--only", nargs="*", help="row ids to run (default: all)")
    args = parser.parse_args(argv)
    rows = _dataset_rows()
    cases = [case for case in CASES if not args.only or case.row_id in args.only]
    releases = _resolve_releases(cases, args.workers)
    scans = _scan_all(releases, args.workers)
    # Proofs run one at a time: a timing taken while other scans load the CPU would overstate it.
    results = [_evaluate(case, rows[case.row_id], releases, scans) for case in cases]
    document = {
        "generated_by": "python3 -m bench.scan_known",
        "python": platform.python_version(),
        "platform": platform.platform(),
        "proof_budget_s": PROOF_BUDGET_S,
        "cases": results,
        "summary": _summary(results),
    }
    OUT.write_text(json.dumps(document, indent=1, ensure_ascii=True) + "\n")
    print(_table(results))
    print(json.dumps(document["summary"], indent=1))
    return 0


def _dataset_rows() -> dict[str, dict]:
    rows = {}
    for path in DATASETS:
        rows.update({row["id"]: row for row in json.loads(path.read_text())})
    return rows


# --- releases -----------------------------------------------------------------------------

def _resolve_releases(cases, workers: int) -> dict[tuple[str, str], dict]:
    """Pick, download and unpack the vulnerable and patched release of every case once."""
    wanted: dict[tuple[str, str], None] = {}
    choices = {}
    for case in cases:
        vulnerable = case.vulnerable or _newest_below(case.project, case.patched,
                                                      case.lowest_vulnerable)
        choices[case.row_id] = (vulnerable, case.patched)
        wanted[(case.project, vulnerable)] = None
        wanted[(case.project, case.patched)] = None
    with ThreadPoolExecutor(workers) as pool:
        fetched = dict(zip(wanted, pool.map(lambda key: _fetch(*key), wanted)))
    fetched["choices"] = choices
    return fetched


def _pypi_json(project: str, version: str | None = None) -> dict:
    url = f"https://pypi.org/pypi/{project}/{version + '/' if version else ''}json"
    with urllib.request.urlopen(url, timeout=60) as response:
        return json.load(response)


def _release_key(version: str) -> tuple[int, ...] | None:
    """Numeric key of a final release; None for pre-releases, dev releases and odd strings."""
    match = re.fullmatch(r"(\d+(?:\.\d+)*)(?:\.post\d+)?", version)
    if not match:
        return None
    parts = [int(part) for part in match.group(1).split(".")]
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


def _newest_below(project: str, patched: str, lowest: str) -> str:
    """The newest final release in [lowest, patched) that has files on PyPI."""
    releases = _pypi_json(project)["releases"]
    upper, lower = _release_key(patched), _release_key(lowest) or (0,)
    candidates = [(key, version) for version, files in releases.items()
                  if files and (key := _release_key(version)) and lower <= key < upper]
    if not candidates:
        raise LookupError(f"{project}: no final release in [{lowest}, {patched})")
    return max(candidates)[1]


def _fetch(project: str, version: str) -> dict:
    """Download the release's sdist (else a wheel), check its sha256 and unpack it."""
    files = _pypi_json(project, version)["urls"]
    chosen = (next((f for f in files if f["packagetype"] == "sdist"), None)
              or next(f for f in files if f["filename"].endswith(".whl")))
    target = WORK / f"{project}-{version}"
    archive = WORK / chosen["filename"]
    WORK.mkdir(parents=True, exist_ok=True)
    if not archive.exists():
        urllib.request.urlretrieve(chosen["url"], archive)
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    if digest != chosen["digests"]["sha256"]:
        raise ValueError(f"{chosen['filename']}: sha256 does not match PyPI")
    if not target.exists():
        _unpack(archive, target)
    return {"project": project, "version": version, "file": chosen["filename"],
            "sha256": digest, "path": target}


def _unpack(archive: Path, target: Path) -> None:
    # The archives are untrusted: tarfile's "data" filter refuses absolute paths, links out of
    # the target and device files; zipfile already strips such paths.
    if archive.name.endswith((".whl", ".zip")):
        with zipfile.ZipFile(archive) as bundle:
            bundle.extractall(target)
    else:
        with tarfile.open(archive) as bundle:
            bundle.extractall(target, filter="data")


# --- scanning -----------------------------------------------------------------------------

def _scan_all(releases: dict, workers: int) -> dict[tuple[str, str], dict]:
    keys = [key for key in releases if key != "choices"]
    with ThreadPoolExecutor(workers) as pool:
        return dict(zip(keys, pool.map(lambda key: _scan(releases[key]["path"]), keys)))


# The exit codes that carry a scan's verdict (taken from the CLI, so a new verdict code cannot
# be mistaken for a crash again); anything else, such as a usage error, is a failed scan.
SCAN_VERDICT_EXITS = (EXIT_SAFE, EXIT_HANGS, EXIT_UNKNOWN, EXIT_CAN_HANG)


def _scan(path: Path) -> dict:
    """The CLI exactly as a user runs it; its JSON plus how long it took."""
    started = time.perf_counter()
    env = dict(os.environ, PYTHONPATH=str(ROOT), NO_COLOR="1")
    try:
        completed = subprocess.run([sys.executable, "-m", "hangproof", "scan", str(path), "--json", "--no-prove"],
                                   capture_output=True, text=True, cwd=ROOT, env=env,
                                   timeout=SCAN_TIMEOUT_S)
    except subprocess.TimeoutExpired:
        return {"error": f"scan took over {SCAN_TIMEOUT_S} s", "seconds": SCAN_TIMEOUT_S}
    seconds = round(time.perf_counter() - started, 1)
    if completed.returncode not in SCAN_VERDICT_EXITS:
        message = completed.stderr.strip()[-300:] or "no message on stderr"
        return {"error": f"exit {completed.returncode}: {message}", "exit": completed.returncode,
                "seconds": seconds}
    report = json.loads(completed.stdout)
    report.update(exit=completed.returncode, seconds=seconds)
    return report


# --- evaluation ---------------------------------------------------------------------------

def _evaluate(case: Case, row: dict, releases: dict, scans: dict) -> dict:
    vulnerable, patched = releases["choices"][case.row_id]
    before = releases[(case.project, vulnerable)]
    after = releases[(case.project, patched)]
    return {
        "id": case.row_id,
        "ref": row["ref"],
        "advisory_url": row["advisory_url"],
        "project": case.project,
        "dataset_mode": row["mode"],
        "vulnerable": _evaluate_vulnerable(row, before, scans[(case.project, vulnerable)]),
        "patched": _evaluate_patched(row, after, scans[(case.project, patched)]),
    }


def _evaluate_vulnerable(row: dict, release: dict, scan: dict) -> dict:
    outcome = _release_facts(release, scan)
    truth = _locate_literal(release["path"], row["literal"])
    outcome["literal_in_source"] = truth is not None
    if "error" in scan or truth is None:
        return outcome
    file, line = truth
    outcome.update(literal_file=file, literal_line=line)
    site = _matching_site(scan, row["pattern"], file, line)
    outcome["found"] = site is not None
    if site is not None:
        outcome["pattern_match"] = ("exact" if site["result"]["pattern"] == row["pattern"]
                                    else "site's regex contains the advisory's")
    if site is None:
        outcome["miss_reason"] = _miss_reason(scan, row["pattern"], file, line)
        outcome["other_findings"] = _other_findings(scan, None)
        return outcome
    result = site["result"]
    outcome.update(site_line=site["line"], call=site["call"], inferred_modes=site["modes"],
                   mode_covers_dataset=row["mode"] in site["modes"],
                   static_verdict=result["verdict"], worst_mode=result["mode"])
    if result["verdict"] == "can-hang":
        outcome.update(_prove_and_fix(result))
    outcome["other_findings"] = _other_findings(scan, site)
    return outcome


def _evaluate_patched(row: dict, release: dict, scan: dict) -> dict:
    outcome = _release_facts(release, scan)
    outcome["literal_in_source"] = _locate_literal(release["path"], row["literal"]) is not None
    if "error" in scan:
        return outcome
    same = [site for site in scan["sites"] if site["result"]["pattern"] == row["pattern"]]
    outcome["advisory_pattern_sites"] = len(same)
    outcome["advisory_pattern_verdicts"] = sorted({site["result"]["verdict"] for site in same})
    return outcome


def _release_facts(release: dict, scan: dict) -> dict:
    facts = {"version": release["version"], "file": release["file"], "sha256": release["sha256"],
             "scan_seconds": scan.get("seconds")}
    if "error" in scan:
        facts["scan_error"] = scan["error"]
    else:
        facts.update(scan_exit=scan["exit"], sites=len(scan["sites"]),
                     skipped=len(scan["skipped"]))
    return facts


def _locate_literal(root: Path, pieces: list[str]) -> tuple[str, int] | None:
    """(file relative to root, 1-based line) where the regex's source text starts.

    The pieces must appear in order, each within MAX_PIECE_GAP characters of the
    previous one: a first piece alone (a common prefix) can also start another regex.
    Occurrences inside a comment line are not the regex.
    """
    for path in sorted(root.rglob("*.py")):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        start = text.find(pieces[0])
        while start >= 0:
            if _pieces_follow(text, start, pieces) and not _in_comment(text, start):
                return str(path.relative_to(root)), text.count("\n", 0, start) + 1
            start = text.find(pieces[0], start + 1)
    return None


def _pieces_follow(text: str, start: int, pieces: list[str]) -> bool:
    position = start + len(pieces[0])
    for piece in pieces[1:]:
        found = text.find(piece, position, position + MAX_PIECE_GAP + len(piece))
        if found < 0:
            return False
        position = found + len(piece)
    return True


def _in_comment(text: str, index: int) -> bool:
    line_start = text.rfind("\n", 0, index) + 1
    return text[line_start:index].lstrip().startswith("#")


def _matching_site(scan: dict, pattern: str, file: str, line: int) -> dict | None:
    """The scan site whose regex text starts where the advisory's does.

    Some advisories quote only the vulnerable part of a longer regex, so a site
    whose regex contains the advisory's at that very place counts too (and is
    marked as such in the output).
    """
    for site in scan["sites"]:
        if (site["file"] == file and site["pattern_line"] == line
                and pattern in site["result"]["pattern"]):
            return site
    return None


def _miss_reason(scan: dict, pattern: str, file: str, line: int) -> str:
    """Why the scan did not report the advisory regex at its place, in the scan's own terms."""
    for item in scan["skipped"]:
        if item["file"] == file and (item["line"] == 0
                                     or 0 <= line - item["line"] <= MAX_CALL_TO_LITERAL_LINES):
            return f"skipped by the scan: {item['reason']}"
    if any(pattern in site["result"]["pattern"] for site in scan["sites"]):
        return "reported, but at another file or line"
    return "no re call takes this literal (e.g. a lexer token table or a wrapper function)"


def _prove_and_fix(result: dict) -> dict:
    """hangproof's full check (measured proof, then a verified fix) on the found regex."""
    flags = result["flags"]
    started = time.perf_counter()
    checked = api.check(result["pattern"], flags, result["mode"], prove=True, fix=True,
                        budget_s=PROOF_BUDGET_S)
    outcome = {"check_seconds": round(time.perf_counter() - started, 1),
               "verdict": checked.verdict.value, "proven": checked.proof is not None
               and checked.proof.proven}
    if checked.proof and checked.proof.curve:
        chars, seconds = checked.proof.curve[-1]
        outcome.update(longest_input=chars, longest_seconds=round(seconds, 3),
                       growth=checked.proof.growth)
    if checked.fix:
        outcome["fix"] = {"pattern": checked.fix.pattern, "how": checked.fix.how,
                          "verified": checked.fix.verified, "agreed": checked.fix.agreed,
                          "disagreed": checked.fix.disagreed,
                          "attack_seconds_after": checked.fix.attack_seconds_after,
                          "residual": checked.fix.residual}
    else:
        outcome["fix"] = None
    return outcome


def _other_findings(scan: dict, advisory_site: dict | None) -> dict:
    """Counts only: other flagged regexes are not named anywhere, since none was checked by hand."""
    others = [site for site in scan["sites"] if site is not advisory_site]
    verdicts = [site["result"]["verdict"] for site in others]
    return {"sites": len(others), "can_hang": verdicts.count("can-hang"),
            "unsupported": verdicts.count("unsupported"), "safe": verdicts.count("safe")}


# --- output -------------------------------------------------------------------------------

def _summary(results: list[dict]) -> dict:
    present = [r for r in results if r["vulnerable"].get("literal_in_source")]
    found = [r for r in present if r["vulnerable"].get("found")]
    flagged = [r for r in found if r["vulnerable"].get("static_verdict") == "can-hang"]
    return {
        "cases": len(results),
        "advisory_literal_in_vulnerable_release": len(present),
        "found_at_right_file_and_line": len(found),
        "dataset_mode_among_inferred_modes": sum(r["vulnerable"]["mode_covers_dataset"]
                                                 for r in found),
        "flagged_can_hang": len(flagged),
        "hang_proven": sum(bool(r["vulnerable"].get("proven")) for r in flagged),
        "fix_verified": sum(bool((r["vulnerable"].get("fix") or {}).get("verified"))
                            for r in flagged),
        "patched_release_without_advisory_pattern": sum(
            r["patched"].get("advisory_pattern_sites") == 0 for r in results),
    }


def _table(results: list[dict]) -> str:
    header = ("advisory regex", "vuln -> patched", "found at", "modes (dataset)", "verdict",
              "proof", "fix", "patched release")
    lines = [header]
    for result in results:
        before, after = result["vulnerable"], result["patched"]
        lines.append((result["id"][:40], f"{before['version']} -> {after['version']}",
                      _found_text(before), _modes_text(before, result["dataset_mode"]),
                      before.get("verdict") or before.get("static_verdict") or "-",
                      _proof_text(before), _fix_text(before), _patched_text(after)))
    widths = [max(len(str(line[i])) for line in lines) for i in range(len(header))]
    return "\n".join("  ".join(str(cell).ljust(width) for cell, width in zip(line, widths))
                     for line in lines)


def _found_text(before: dict) -> str:
    if "scan_error" in before:
        return "scan error"
    if not before.get("literal_in_source"):
        return "literal not in release"
    where = f"{before['literal_file']}:{before['literal_line']}"
    return where if before.get("found") else f"MISSED {where}"


def _modes_text(before: dict, dataset_mode: str) -> str:
    if not before.get("found"):
        return "-"
    return f"{','.join(before['inferred_modes'])} ({dataset_mode})"


def _proof_text(before: dict) -> str:
    if not before.get("proven"):
        return "not proven" if "proven" in before else "-"
    return f"{before['longest_seconds']} s @ {before['longest_input']} ch"


def _fix_text(before: dict) -> str:
    fix = before.get("fix")
    if not fix:
        return "none" if "fix" in before else "-"
    return "verified" if fix["verified"] else f"unverified ({fix['disagreed']} differ)"


def _patched_text(after: dict) -> str:
    if "scan_error" in after:
        return "scan error"
    if after["advisory_pattern_sites"] == 0:
        return "gone"
    return "still there: " + ",".join(after["advisory_pattern_verdicts"])


if __name__ == "__main__":
    sys.exit(main())
