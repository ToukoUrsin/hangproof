"""Render results for people (short text) and for programs (JSON).

Text puts the verdict first and writes the evidence as Python a reader can
paste to reproduce it. JSON keys are stable; see result_to_json and
scan_to_json for the schema. Colour is used only on a terminal and never
when NO_COLOR is set (https://no-color.org).
"""
from __future__ import annotations

import os
import re

from hangproof.model import Fix, Proof, Pump, Result, Verdict

JSON_SCHEMA_VERSION = 1

# The longest curve that stays a "tiny table"; the earliest rows are the least
# interesting because they all run in microseconds.
MAX_CURVE_ROWS = 8

# Past this, the pattern line would push the verdict and the attack off screen.
MAX_PATTERN_DISPLAY_CHARS = 200

_FLAG_NAMES = (
    ("ASCII", re.ASCII), ("IGNORECASE", re.IGNORECASE), ("LOCALE", re.LOCALE),
    ("MULTILINE", re.MULTILINE), ("DOTALL", re.DOTALL), ("UNICODE", re.UNICODE),
    ("VERBOSE", re.VERBOSE), ("DEBUG", re.DEBUG),
)

_HEADLINE_COLOUR = {
    Verdict.SAFE: "32", Verdict.CAN_HANG: "33", Verdict.HANGS_PROVEN: "1;31",
    Verdict.UNSUPPORTED: "35", Verdict.INVALID: "31",
}

_LABEL_WIDTH = 9


def use_colour(stream, environ=os.environ) -> bool:
    """Colour only for a person at a terminal who has not opted out.

    no-color.org: NO_COLOR disables colour when present and not empty.
    """
    if environ.get("NO_COLOR"):
        return False
    isatty = getattr(stream, "isatty", None)
    return bool(isatty and isatty())


def render_text(result: Result, colour: bool = False) -> str:
    """The full human report for one checked pattern, ending in a newline."""
    lines = [headline(result, colour)]
    lines += _labelled("pattern", ["P = " + _display_literal(result.pattern)])
    if result.flags:
        lines += _labelled("flags", [flag_expression(result.flags)])
    lines += _evidence_lines(result)
    return "\n".join(lines) + "\n"


def headline(result: Result, colour: bool = False) -> str:
    """One line that answers the question; everything after it is evidence."""
    word, detail = _headline_parts(result)
    return f"{_paint(word, result.verdict, colour)}: {_printable(detail)}"


def attack_code(result: Result) -> str | None:
    """Python that reproduces the attack against ``P``, or None when there is none.

    With a measured curve the repeat count is the one of the largest input
    measured, so the line reproduces the slowest run; without one it is n.
    """
    if not result.pumps:
        return None
    pump = result.pumps[0]
    call = result.proof.call if result.proof else f"re.{result.mode}"
    subject = _attack_subject(pump, _measured_repeats(pump, result.proof))
    flags = f", {flag_expression(result.flags)}" if result.flags else ""
    return f"{call}(P, {subject}{flags})"


def flag_expression(flags: int) -> str:
    """Flags as Python source, e.g. ``re.IGNORECASE | re.MULTILINE``."""
    parts = [f"re.{name}" for name, bit in _FLAG_NAMES if flags & bit]
    unknown = flags & ~sum(bit for _, bit in _FLAG_NAMES)
    if unknown:
        parts.append(hex(unknown))
    return " | ".join(parts) if parts else "0"


def flag_names(flags: int) -> list[str]:
    return [name for name, bit in _FLAG_NAMES if flags & bit]


def python_literal(text: str) -> str:
    """A Python string literal that evaluates to exactly ``text``.

    Raw strings keep regex backslashes readable, so they are preferred;
    repr() is the fallback because it escapes everything a terminal could
    misread (NUL, newlines, escape sequences that would move the cursor).
    """
    if text.isprintable() and not _ends_in_odd_backslashes(text):
        for quote in ("'", '"', "'''", '"""'):
            if quote[0] not in text:
                return f"r{quote}{text}{quote}"
            if len(quote) == 3 and quote not in text and not text.endswith(quote[0]):
                return f"r{quote}{text}{quote}"
    return repr(text)


def result_to_json(result: Result) -> dict:
    """A JSON-ready dict for one result. Keys never change within a schema version.

    schema       int, JSON_SCHEMA_VERSION
    pattern      str, exactly as analysed
    flags        int, the re flag bits; flag_names lists them by name
    mode         "search" | "match" | "fullmatch"
    verdict      "safe" | "can-hang" | "hangs-proven" | "unsupported" | "invalid"
    pumps        [{kind, degree, prefix, pump, suffix, where}], the attack first
    attack       str | null, Python that reproduces the attack against P
    proof        null | {call, curve: [[chars, seconds], ...], proven, growth}
    fix          null | {pattern, how, attack_seconds_after, agreed, disagreed, verified,
                         counterexample (str | null), residual ("safe", a growth, or "")}
    unsupported  [str], constructs that stopped the analysis
    notes        [str]
    """
    return {
        "schema": JSON_SCHEMA_VERSION,
        "pattern": result.pattern,
        "flags": result.flags,
        "flag_names": flag_names(result.flags),
        "mode": result.mode,
        "verdict": result.verdict.value,
        "pumps": [_pump_to_json(pump) for pump in result.pumps],
        "attack": attack_code(result),
        "proof": _proof_to_json(result.proof),
        "fix": _fix_to_json(result.fix),
        "unsupported": list(result.unsupported),
        "notes": list(result.notes),
    }


def scan_to_json(root: str, checked, skipped) -> dict:
    """A JSON-ready dict for a scan.

    schema   int, JSON_SCHEMA_VERSION
    root     str, the path that was scanned
    sites    [{file, line, col, pattern_line, call, modes, note, result}], result as in
             result_to_json; line and col are the call's, pattern_line where its regex text starts
    skipped  [{file, line, reason}], what was found but not analysed (line 0 = whole file)
    """
    return {
        "schema": JSON_SCHEMA_VERSION,
        "root": root,
        "sites": [_site_to_json(site, result) for site, result in checked],
        "skipped": [{"file": item.file, "line": item.line, "reason": item.reason}
                    for item in skipped],
    }


def render_scan_text(checked, skipped, files_scanned: int, colour: bool = False) -> str:
    """One line per regex site, the evidence under each one that is not safe, then a summary."""
    lines: list[str] = []
    for site, result in checked:
        word = _paint(_headline_parts(result)[0], result.verdict, colour)
        location = _printable(f"{site.file}:{site.line}:{site.col}")
        lines.append(f"{location}  {word}  {site.call}  {_display_literal(site.pattern)}")
        if result.verdict is not Verdict.SAFE:
            details = [headline(result)] + _evidence_lines(result)
            if site.note:
                details += _labelled("site", [site.note])
            lines += ["    " + line for line in details]
    for item in skipped:
        where = f"{item.file}:{item.line}" if item.line else item.file
        lines.append(_printable(f"{where}  SKIPPED  {item.reason}"))
    lines.append(_scan_summary(checked, skipped, files_scanned))
    return "\n".join(lines) + "\n"


def _headline_parts(result: Result) -> tuple[str, str]:
    call = f"re.{result.mode}"
    if result.verdict is Verdict.SAFE:
        return "SAFE", (f"{call} cannot backtrack catastrophically on this pattern "
                        "(no ambiguous loop)")
    if result.verdict is Verdict.INVALID:
        return "INVALID", "re.compile rejects this pattern"
    if result.verdict is Verdict.UNSUPPORTED:
        return "UNSUPPORTED", f"cannot analyse {'; '.join(result.unsupported)}, so no verdict"
    growth = _growth_kind(result.pumps[0])
    if result.verdict is Verdict.HANGS_PROVEN:
        chars, seconds = result.proof.curve[-1]
        return "HANGS", (f"{result.proof.call} took {seconds:.2f} s on a {chars:,}-character "
                         f"input ({growth})")
    return "CAN HANG", f"{growth} backtracking under {call}; not proven by a measured run"


def _paint(word: str, verdict: Verdict, colour: bool) -> str:
    if not colour:
        return word
    return f"\x1b[{_HEADLINE_COLOUR[verdict]}m{word}\x1b[0m"


def _evidence_lines(result: Result) -> list[str]:
    lines: list[str] = []
    attack = attack_code(result)
    if attack:
        lines += _labelled("attack", [attack])
        lines += _labelled("where", [result.pumps[0].where])
    if result.proof:
        lines += _labelled("curve", _curve_rows(result.proof))
        lines += _labelled("growth", [result.proof.growth])
    if result.fix:
        lines += _labelled("fix", _fix_rows(result.fix))
    for note in result.notes:
        lines += _labelled("note", [note])
    return lines


def _labelled(label: str, rows: list[str]) -> list[str]:
    indent = " " * _LABEL_WIDTH
    return [(label.ljust(_LABEL_WIDTH) if i == 0 else indent) + _printable(row)
            for i, row in enumerate(rows)]


def _printable(text: str) -> str:
    # Notes, locations and file names can carry pieces of the pattern or of a
    # hostile file name; a raw ESC or newline there would rewrite the terminal.
    return text if text.isprintable() else repr(text)[1:-1]


def _curve_rows(proof: Proof) -> list[str]:
    shown = proof.curve[-MAX_CURVE_ROWS:]
    rows = [f"{'chars':>9}  {'seconds':>9}"]
    hidden = len(proof.curve) - len(shown)
    if hidden:
        rows.append(f"{'...':>9}  ({hidden} shorter inputs not shown)")
    for chars, seconds in shown:
        rows.append(f"{chars:>9,}  {seconds:>9.4f}")
    if proof.proven:
        rows[-1] += "  <- hang"
    return rows


def _fix_rows(fix: Fix) -> list[str]:
    rows = ["P = " + _display_literal(fix.pattern), f"how: {fix.how}"]
    compared = fix.agreed + fix.disagreed
    if fix.verified:
        rows.append(f"evidence: the attack now runs in {fix.attack_seconds_after:.4f} s; same "
                    f"result as the original on all {compared:,} test strings")
    elif fix.disagreed:
        rows.append(f"UNVERIFIED: differs from the original on {fix.disagreed:,} of "
                    f"{compared:,} test strings")
    else:
        rows.append("UNVERIFIED: no test strings were compared")
    if fix.counterexample is not None and not fix.verified:
        rows.append(f"counterexample: {fix.counterexample!r} (the two patterns disagree on it)")
    if fix.residual:
        rows.append("residual worst case: " + _residual_text(fix.residual))
    return rows


def _residual_text(residual: str) -> str:
    # A rewrite can defuse the measured attack yet keep a gentler super-linear
    # path; saying only "fixed" would read as "now linear".
    if residual == "safe":
        return "safe"
    return f"{residual}: defuses this attack, still not linear"


def _growth_kind(pump: Pump) -> str:
    if pump.kind == "exponential":
        return "exponential"
    return f"polynomial, degree {pump.degree}"


def _measured_repeats(pump: Pump, proof: Proof | None) -> int | None:
    if proof is None or not proof.curve or not pump.pump:
        return None
    chars = proof.curve[-1][0]
    pumped = chars - len(pump.prefix) - len(pump.suffix)
    if pumped <= 0 or pumped % len(pump.pump):
        return None
    return pumped // len(pump.pump)


def _attack_subject(pump: Pump, repeats: int | None) -> str:
    count = "n" if repeats is None else str(repeats)
    parts = [f"{pump.pump!r} * {count}"]
    if pump.prefix:
        parts.insert(0, repr(pump.prefix))
    if pump.suffix:
        parts.append(repr(pump.suffix))
    return " + ".join(parts)


def _display_literal(text: str) -> str:
    literal = python_literal(text)
    if len(literal) <= MAX_PATTERN_DISPLAY_CHARS:
        return literal
    return f"{literal[:MAX_PATTERN_DISPLAY_CHARS]}...  ({len(text):,} characters, cut for display)"


def _ends_in_odd_backslashes(text: str) -> bool:
    # A raw string cannot end in an odd run of backslashes: the last one
    # would escape the closing quote.
    return (len(text) - len(text.rstrip("\\"))) % 2 == 1


def _scan_summary(checked, skipped, files_scanned: int) -> str:
    counts: dict[str, int] = {}
    for _, result in checked:
        word, _ = _headline_parts(result)
        counts[word.lower()] = counts.get(word.lower(), 0) + 1
    tally = ", ".join(f"{count} {word}" for word, count in counts.items()) or "none found"
    summary = f"{len(checked)} regex sites in {files_scanned} Python files: {tally}"
    if skipped:
        summary += f"; {len(skipped)} skipped (not analysed, see above)"
    return summary


def _pump_to_json(pump: Pump) -> dict:
    return {"kind": pump.kind, "degree": pump.degree, "prefix": pump.prefix,
            "pump": pump.pump, "suffix": pump.suffix, "where": pump.where}


def _proof_to_json(proof: Proof | None) -> dict | None:
    if proof is None:
        return None
    return {"call": proof.call, "curve": [[chars, seconds] for chars, seconds in proof.curve],
            "proven": proof.proven, "growth": proof.growth}


def _fix_to_json(fix: Fix | None) -> dict | None:
    if fix is None:
        return None
    return {"pattern": fix.pattern, "how": fix.how,
            "attack_seconds_after": fix.attack_seconds_after,
            "agreed": fix.agreed, "disagreed": fix.disagreed, "verified": fix.verified,
            "counterexample": fix.counterexample, "residual": fix.residual}


def _site_to_json(site, result: Result) -> dict:
    return {"file": site.file, "line": site.line, "col": site.col,
            "pattern_line": site.pattern_line, "call": site.call, "modes": list(site.modes),
            "note": site.note, "result": result_to_json(result)}
