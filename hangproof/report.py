"""Render results for people (short text) and for programs (JSON).

Text puts the verdict first and writes the evidence as Python a reader can
paste to reproduce it. JSON keys are stable; see result_to_json and
scan_to_json for the schema. Colour is used only on a terminal and never
when NO_COLOR is set (https://no-color.org).
"""
from __future__ import annotations

import os
import re
import shutil

from .fix.verify import CALL_SHAPES, SHAPE_WORDS, describe_python
from .model import (EXPONENTIAL, FINITE, SEVERE, SEVERE_INPUT_CHARS, Fix, FixStep, Proof, Pump,
                    Result, Verdict, Why)
from .sweep import LINEAR_BUT_SLOW

# 2: a rewrite that failed verification moved from "fix" to "candidate", so a
# consumer that applies "fix" can never apply an unverified one.
# 3: a scan records the paths it was given ("paths"), since it takes several.
JSON_SCHEMA_VERSION = 5

# The longest curve that stays a "tiny table"; the earliest rows are the least
# interesting because they all run in microseconds.
MAX_CURVE_ROWS = 8

# Past this, the pattern line would push the verdict and the attack off screen.
MAX_PATTERN_DISPLAY_CHARS = 200

# A step is never cut shorter than this, however narrow the terminal claims to
# be: below it the rule's own name no longer fits.
MIN_FIT_WIDTH = 20

# A fix made of more rewrite steps than this is summarised; JSON keeps every step.
MAX_FIX_STEPS = 4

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
# fix.search's shortfall for a rewrite that still hangs: "partial: defuses the
# found attack, still hangs at N chars".
_PARTIAL_PREFIX = "partial: "
_PARTIAL_HANG = re.compile(r"still hangs at ([\d,]+) chars")
_SCAN_INDENT = "    "


def use_colour(stream, environ=os.environ) -> bool:
    """Colour only for a person at a terminal who has not opted out.

    no-color.org: NO_COLOR disables colour when present and not empty.
    """
    if environ.get("NO_COLOR"):
        return False
    isatty = getattr(stream, "isatty", None)
    return bool(isatty and isatty())


def render_text(result: Result, colour: bool = False, width: int | None = None) -> str:
    """The full human report for one checked pattern, ending in a newline.

    width is the terminal's (asked of the system when None); only the
    summarised fix steps are cut to it, never code a reader may paste.
    """
    lines = [headline(result, colour)]
    lines += _labelled("pattern", ["P = " + _display_literal(result.pattern)])
    if result.flags:
        lines += _labelled("flags", [flag_expression(result.flags)])
    lines += _evidence_lines(result, width or _terminal_width())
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


def format_duration(seconds: float) -> str:
    """A time a person reads at a glance: "3.27 s", "476 ms", "0.02 ms".

    Below 0.01 ms the timer's own overhead dominates, so the report claims no
    more than "< 0.01 ms". JSON keeps the raw seconds.
    """
    milliseconds = seconds * 1000
    if round(milliseconds) >= 1000:
        return f"{seconds:.2f} s"
    if milliseconds >= 1:
        return f"{milliseconds:.0f} ms"
    if milliseconds >= 0.01:
        return f"{milliseconds:.2f} ms"
    return "< 0.01 ms"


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
    severity     null | "severe" | "needs-long-input", for hangs-proven only: severe when
                 the proof needed at most 1,000 characters of input
    attack_length  null | int, characters of the input the proof rests on (hangs-proven)
    pumps        [{kind, degree, prefix, pump, suffix, where, bound, why}], the attack first;
                 bound is null, or the repeat count of a counted repeat x{m,n} after
                 which that pump stops growing; why is null, or why it hangs:
                 {pattern (the regex as Python's parser reads it; spans index into it),
                  as_parsed (true when that differs from the pattern as written),
                  pump, loop_spans [[start, end], ...] (the loops it lives in),
                  readings [[{char_index, pattern_span [start, end], restarts null or
                  [start, end] of the loop whose new round that character starts}, ...],
                  ...] (two different readings of the pump for an exponential pump,
                  one per loop for a polynomial one), text (one line)}
    attack       str | null, Python that reproduces the attack against P
    proof        null | {call, curve: [[chars, seconds], ...], proven, growth, stopped}; stopped
                 means the last run was killed at the time limit, its seconds a lower bound
    fix          null | a verified rewrite, safe to apply in the calls verified_for names:
                 {pattern, how, attack_seconds_after, agreed, disagreed, verified (true),
                  counterexample (null), residual ("safe", a growth, or ""),
                  verified_for (call shapes the rewrite was checked in),
                  steps [{rule, before, after, reason, exact}], shortfall (null),
                  evidence (str: what vouches for it, as the fixer words it),
                  needs_python ("3.11" when it uses possessive or atomic syntax, else ""),
                  python (str: that requirement in words)}
    candidate    null | a rewrite that failed verification, same keys as fix with
                 verified false and counterexample or shortfall saying why; never apply it
    unsupported  [str], constructs that stopped the analysis
    notes        [str]
    notation     null | {meant, flags, meant_verdict, command}: when a pasted pattern
                 looks like source notation (/.../i, doubled backslashes), the other
                 reading, its verdict by static analysis alone and the command that
                 checks it; the verdict above is always for the pattern as typed
    """
    return {
        "schema": JSON_SCHEMA_VERSION,
        "pattern": result.pattern,
        "flags": result.flags,
        "flag_names": flag_names(result.flags),
        "mode": result.mode,
        "verdict": result.verdict.value,
        "severity": result.severity,
        "attack_length": result.attack_length,
        "pumps": [_pump_to_json(pump) for pump in result.pumps],
        "attack": attack_code(result),
        "proof": _proof_to_json(result.proof),
        "fix": _fix_to_json(result.fix) if result.fix and result.fix.verified else None,
        "candidate": _fix_to_json(result.fix) if result.fix and not result.fix.verified else None,
        "unsupported": list(result.unsupported),
        "notes": list(result.notes),
        "notation": None if result.notation is None else {
            "meant": result.notation.meant, "flags": result.notation.flags,
            "meant_verdict": result.notation.meant_verdict.value,
            "command": result.notation.command},
    }


def scan_to_json(root: str, checked, skipped, paths=None) -> dict:
    """A JSON-ready dict for a scan.

    schema   int, JSON_SCHEMA_VERSION
    root     str, the path every file name is relative to: the one path scanned, or "."
             when several were (each name then starts with its own path)
    paths    [str], the paths as given
    sites    [{file, line, col, pattern_line, call, modes, uses, note, result}], result as in
             result_to_json; line and col are the call's, pattern_line where its regex text
             starts; uses lists each use as written with its call shape
    skipped  [{file, line, reason}], what was found but not analysed (line 0 = whole file)
    """
    return {
        "schema": JSON_SCHEMA_VERSION,
        "root": root,
        "paths": list(paths) if paths is not None else [root],
        "sites": [_site_to_json(site, result) for site, result in checked],
        "skipped": [{"file": item.file, "line": item.line, "reason": item.reason}
                    for item in skipped],
    }


def render_scan_text(checked, skipped, files_scanned: int, colour: bool = False,
                     width: int | None = None) -> str:
    """One line per regex site, the evidence under each one that is not safe, then a summary."""
    evidence_width = (width or _terminal_width()) - len(_SCAN_INDENT)
    lines: list[str] = []
    for site, result in checked:
        word = _paint(_headline_parts(result)[0], result.verdict, colour)
        location = _printable(f"{site.file}:{site.line}:{site.col}")
        lines.append(f"{location}  {word}  {site.call}  {_display_literal(site.pattern)}")
        if result.verdict is not Verdict.SAFE:
            details = [headline(result)] + _evidence_lines(result, evidence_width)
            if site.note:
                details += _labelled("site", [site.note])
            lines += [_SCAN_INDENT + line for line in details]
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
        if result.proof.stopped:
            timing = f"ran for over {seconds:g} s (stopped)"
        else:
            timing = f"took {format_duration(seconds)}"
        # A finite blow-up has one fixed attack, not a family of growing ones.
        article = "this" if result.pumps[0].kind == FINITE else "a"
        return "HANGS", (f"{result.proof.call} {timing} on {article} {chars:,}-character "
                         f"input ({growth}); {_severity_text(result)}")
    if result.pumps[0].kind == FINITE or result.pumps[0].degree == 1:
        return "CAN HANG", f"{growth}, under {call}; not proven by a measured run"
    return "CAN HANG", f"{growth} backtracking under {call}; not proven by a measured run"


def _paint(word: str, verdict: Verdict, colour: bool) -> str:
    if not colour:
        return word
    return f"\x1b[{_HEADLINE_COLOUR[verdict]}m{word}\x1b[0m"


def _evidence_lines(result: Result, width: int) -> list[str]:
    lines: list[str] = []
    attack = attack_code(result)
    if attack:
        lines += _labelled("attack", [attack])
        lines += _labelled("where", [result.pumps[0].where])
        if result.pumps[0].why is not None:
            lines += _labelled("why", [result.pumps[0].why.text])
    if result.proof:
        lines += _labelled("curve", _curve_rows(result.proof))
        lines += _labelled("growth", [result.proof.growth])
    if result.fix and result.fix.verified:
        lines += _labelled("fix", _fix_rows(result.fix, width - _LABEL_WIDTH))
    elif result.fix and is_partial(result.fix):
        lines += _labelled("partial", _partial_rows(result.fix, width - _LABEL_WIDTH))
    elif result.fix:
        lines += _labelled("rejected", _rejected_rows(result.fix, width - _LABEL_WIDTH))
    lines += _labelled("limits", _unsupported_rows(result))
    for note in result.notes:
        lines += _labelled("note", [note])
    return lines


def _unsupported_rows(result: Result) -> list[str]:
    """One row per construct the analysis skipped, under any verdict.

    A hang found elsewhere in the pattern does not cover the skipped part,
    which may hide a worse one; the reader must see both.
    """
    elsewhere = {Verdict.HANGS_PROVEN: " (a hang elsewhere was still measured)",
                 Verdict.CAN_HANG: " (a hang elsewhere was still found)"}
    suffix = elsewhere.get(result.verdict, "")
    return [f"not analysed: {construct}{suffix}" for construct in result.unsupported]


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
    rows = [f"{'chars':>9}  {'time':>10}"]
    hidden = len(proof.curve) - len(shown)
    if hidden:
        rows.append(f"{'...':>9}  ({hidden} shorter inputs not shown)")
    for chars, seconds in shown:
        rows.append(f"{chars:>9,}  {format_duration(seconds):>10}")
    if proof.stopped:
        chars, seconds = shown[-1]
        stopped_at = f">{seconds:g} s"
        rows[-1] = f"{chars:>9,}  {stopped_at:>10}  <- hang (stopped at the limit)"
    elif proof.proven:
        rows[-1] += "  <- hang"
    return rows


def _fix_rows(fix: Fix, width: int) -> list[str]:
    """A verified rewrite: ready to paste as P, with its evidence."""
    rows = ["P = " + _display_literal(fix.pattern)] + _step_rows(fix.steps, width)
    after = format_duration(fix.attack_seconds_after)
    rows.append(f"evidence: the attack now runs in {after}; {evidence_text(fix)}")
    rows.append("python: " + describe_python(fix.needs_python))
    rows += _drop_in_rows(fix)
    if fix.residual:
        rows.append("residual worst case: " + _residual_text(fix.residual))
    return rows


def _drop_in_rows(fix: Fix) -> list[str]:
    """Which calls the rewrite may replace the original in, exactly as verified.

    A rewrite checked on one re.search from position 0 can still change what
    findall or a search from a later position returns, so those are named.
    """
    if not fix.verified_for:
        return []
    rows = ["drop-in for: " + ", ".join(SHAPE_WORDS[shape] for shape in CALL_SHAPES
                                        if shape in fix.verified_for)]
    missing = [SHAPE_WORDS[shape] for shape in CALL_SHAPES if shape not in fix.verified_for]
    if missing:
        rows.append("not a drop-in for: " + ", ".join(missing))
    return rows


def is_partial(fix: Fix) -> bool:
    """A rewrite the prover still finds hanging: it means the same and defuses the
    attack found first, but is not a fix (fix.search marks its shortfall so)."""
    return not fix.verified and (fix.shortfall or "").startswith(_PARTIAL_PREFIX)


def _partial_rows(fix: Fix, width: int) -> list[str]:
    """A partial rewrite, labelled as such: never "P = ...", never a copyable fix."""
    still_hangs = _PARTIAL_HANG.search(fix.shortfall)
    where = f"still hangs at {still_hangs[1]} chars" if still_hangs else fix.shortfall
    rows = [f"Partial rewrite: {where}; it defuses the attack above, but it is not a fix",
            "not a fix, do not copy: " + _display_literal(fix.pattern)]
    rows += _step_rows(fix.steps, width)
    if fix.residual:
        rows.append("residual worst case: " + _residual_text(fix.residual))
    return rows


def _rejected_rows(fix: Fix, width: int) -> list[str]:
    """A rewrite that failed verification, shown so the user sees what was tried.

    It is never written as "P = ..." and gets no residual: both would make a
    regex that changes the program's behaviour look ready to paste.
    """
    compared = fix.agreed + fix.disagreed
    if fix.disagreed:
        example = f" e.g. on {fix.counterexample!r}" if fix.counterexample is not None else ""
        verdict = (f"candidate rewrite, NOT equivalent: differs{example} "
                   f"({fix.disagreed:,} of {compared:,} test strings)")
    elif fix.shortfall:
        verdict = f"candidate rewrite, NOT verified: {fix.shortfall}"
    else:
        verdict = "candidate rewrite, NOT verified: no test strings were compared"
    candidate = "not a fix, do not copy: " + _display_literal(fix.pattern)
    return [verdict, candidate] + _step_rows(fix.steps, width)


def evidence_text(fix: Fix) -> str:
    """What vouches for the rewrite, in the fixer's own words (Fix.evidence), so
    the CLI, the JSON and the page say the same; counted here only for a Fix
    made without them."""
    if fix.evidence:
        return fix.evidence
    return f"same result as the original on all {fix.agreed + fix.disagreed:,} test strings"


def _step_rows(steps: tuple[FixStep, ...], width: int) -> list[str]:
    """The rewrite as a numbered list: one change a line, each cut to the terminal width."""
    rows = [_fit(f"{number}. {step.rule}: {step.before} -> {step.after}", width)
            for number, step in enumerate(steps[:MAX_FIX_STEPS], start=1)]
    if len(steps) > MAX_FIX_STEPS:
        rows.append(f"... {len(steps) - MAX_FIX_STEPS} more steps (--json has every step)")
    return rows


def _fit(text: str, width: int) -> str:
    width = max(width, MIN_FIT_WIDTH)
    return text if len(text) <= width else text[:width - 3] + "..."


def _terminal_width() -> int:
    # COLUMNS, then the terminal, then 80 for a pipe: what the reader will see.
    return shutil.get_terminal_size().columns


def _residual_text(residual: str) -> str:
    # A rewrite can defuse the measured attack yet keep a gentler super-linear
    # path; saying only "fixed" would read as "now linear".
    if residual == "safe":
        return "safe"
    return f"{residual}: defuses this attack, still not linear"


def _severity_text(result: Result) -> str:
    if result.severity == SEVERE:
        return f"severe: under {SEVERE_INPUT_CHARS:,} characters of input are enough"
    return f"needs long input: about {result.attack_length:,} characters"


def _growth_kind(pump: Pump) -> str:
    if pump.bound is not None:
        # every loop it uses is a counted repeat: the blow-up is fixed in size
        return (f"finite blow-up: its loops repeat at most {pump.bound:,} times, so the work "
                f"grows with the pattern, not the input ({_unbounded_growth_kind(pump)} "
                f"up to that)")
    return _unbounded_growth_kind(pump)


def _unbounded_growth_kind(pump: Pump) -> str:
    if pump.kind == EXPONENTIAL:
        return "exponential"
    if pump.kind == FINITE:
        return "finite blow-up: the work grows with the pattern, not the input"
    # Degree 1 is linear per start: slow only because each start costs much.
    if pump.degree == 1:
        return LINEAR_BUT_SLOW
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
    if pump.kind == FINITE:
        return repr(pump.prefix + pump.suffix)   # one fixed string: nothing to repeat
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
            "pump": pump.pump, "suffix": pump.suffix, "where": pump.where, "bound": pump.bound,
            "why": _why_to_json(pump.why)}


def _why_to_json(why: Why | None) -> dict | None:
    if why is None:
        return None
    return {"pattern": why.pattern, "as_parsed": why.as_parsed, "pump": why.pump,
            "loop_spans": [list(span) for span in why.loops], "text": why.text,
            "readings": [[{"char_index": index,
                           "pattern_span": list(span) if span else None,
                           "restarts": list(restart) if restart else None}
                          for index, (span, restart) in enumerate(zip(reading.spans,
                                                                      reading.restarts))]
                         for reading in why.readings]}


def _proof_to_json(proof: Proof | None) -> dict | None:
    if proof is None:
        return None
    return {"call": proof.call, "curve": [[chars, seconds] for chars, seconds in proof.curve],
            "proven": proof.proven, "growth": proof.growth, "stopped": proof.stopped}


def _fix_to_json(fix: Fix | None) -> dict | None:
    if fix is None:
        return None
    return {"pattern": fix.pattern, "how": fix.how,
            "attack_seconds_after": fix.attack_seconds_after,
            "agreed": fix.agreed, "disagreed": fix.disagreed, "verified": fix.verified,
            "counterexample": fix.counterexample, "residual": fix.residual,
            "evidence": evidence_text(fix),
            "verified_for": list(fix.verified_for),
            "needs_python": fix.needs_python, "python": describe_python(fix.needs_python),
            "steps": [{"rule": step.rule, "before": step.before, "after": step.after,
                       "reason": step.reason, "exact": step.exact} for step in fix.steps],
            "shortfall": fix.shortfall}


def _site_to_json(site, result: Result) -> dict:
    return {"file": site.file, "line": site.line, "col": site.col,
            "pattern_line": site.pattern_line, "call": site.call, "modes": list(site.modes),
            "uses": [{"call": use, "shape": shape} for use, shape in site.uses],
            "note": site.note, "result": result_to_json(result)}
