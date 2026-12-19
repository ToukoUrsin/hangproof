"""The one-call pipeline: analyse a pattern, prove the worst attack, suggest a fix.

Each stage lives in its own module; this one only decides the order, what
counts as a verdict, and what the user is told when a stage cannot answer.
"""
from __future__ import annotations

import math
import re
import time
from collections.abc import Iterable
from dataclasses import replace

from hangproof import ambiguity, syntax
from hangproof import fix as fixing
from hangproof import prove as proving
from hangproof.model import Pump, Proof, Result, Verdict
from hangproof.notation import notation_hint

MODES = ("search", "match", "fullmatch")

# Bigger patterns make the pair and triple products of the NFA analysis
# explode in time and memory; no real-world regex we know of comes close.
MAX_PATTERN_CHARS = 100_000

# Each proof attempt grows an input until it hangs or hits the length cap,
# which can take tens of seconds; past the steepest few pumps the odds of a
# proof drop while the wait keeps growing.
MAX_PUMPS_TO_PROVE = 3

# A budget is how long one measured run must take to count as a hang. Above a
# minute the user is waiting on us, not on the regex.
MAX_BUDGET_S = 60.0


class PatternTooLong(ValueError):
    """The pattern is longer than hangproof agrees to analyse."""


def check(pattern: str, flags: int = 0, mode: str = "search", prove: bool = True,
          fix: bool = True, budget_s: float = 1.0) -> Result:
    """Decide whether ``re.<mode>(pattern, s, flags)`` can hang, and prove it.

    The verdict is HANGS_PROVEN only when a measured run of CPython's re took
    longer than ``budget_s``; a static finding alone is CAN_HANG. Result.pumps
    is ordered steepest first, except that the pump the proof measured (if
    any) is moved to the front, so pumps[0] is always the attack to show.
    """
    validate_arguments(pattern, mode, budget_s)
    result = _check(pattern, flags, mode, prove, fix, budget_s)
    # The pattern as given is always what was analysed; a pasted literal only earns
    # a note pointing at the regex it probably wraps, first so it is not missed.
    hint = notation_hint(pattern)
    return replace(result, notes=(hint, *result.notes)) if hint else result


def _check(pattern: str, flags: int, mode: str, prove: bool, fix: bool,
           budget_s: float) -> Result:
    base = Result(pattern=pattern, flags=flags, mode=mode, verdict=Verdict.SAFE)

    compile_error = _compile_error(pattern, flags)
    if compile_error is not None:
        return replace(base, verdict=Verdict.INVALID, notes=(compile_error,))

    try:
        analysis = ambiguity.analyse(pattern, flags, mode)
    except syntax.InvalidPattern as exc:
        return replace(base, verdict=Verdict.INVALID, notes=(str(exc),))
    except RecursionError:
        too_deep = "nesting too deep to analyse (Python's recursion limit)"
        return replace(base, verdict=Verdict.UNSUPPORTED, unsupported=(too_deep,))
    base = replace(base, unsupported=analysis.unsupported, notes=analysis.notes)
    if not analysis.pumps:
        # A part we could not analyse may hide a pump, so "no pump found" is
        # only SAFE when every construct was analysed.
        verdict = Verdict.UNSUPPORTED if analysis.unsupported else Verdict.SAFE
        return replace(base, verdict=verdict)

    ranked = rank_pumps(analysis.pumps)
    notes: list[str] = list(analysis.notes)
    proof = None
    if prove:
        ranked, proof = _prove_steepest(pattern, flags, mode, ranked, budget_s)
        if not proof.proven:
            notes.append(_unproven_note(budget_s))
    else:
        notes.append("proof not run: this is a static finding only")

    suggestion = None
    if fix:
        # Verify the fix at the length that hung, so "now fast" is measured on
        # the very input that proved the hang.
        attack_chars = proof.curve[-1][0] if proof is not None and proof.curve else 5_000
        found = fixing.search(pattern, flags, mode, ranked, attack_chars=attack_chars)
        suggestion = found.fix
        if suggestion is None:
            notes.append("no rewrite found that hangproof could verify")
        if found.note:
            notes.append(found.note)
    verdict = Verdict.HANGS_PROVEN if proof is not None and proof.proven else Verdict.CAN_HANG
    return replace(base, verdict=verdict, pumps=ranked, proof=proof, fix=suggestion,
                   notes=tuple(notes))


def check_worst(pattern: str, flags: int, modes: Iterable[str], prove: bool = True,
                fix: bool = True, budget_s: float = 1.0) -> Result:
    """Check one pattern under several call modes and return the most dangerous result.

    No mode is the worst case for every pattern: search tries every start
    position, but fullmatch cannot stop at the first accepting state, so
    ``(a|a)*`` is instant under search and exponential under fullmatch.
    Every mode is analysed statically (cheap); only the worst is proved.
    """
    modes = tuple(dict.fromkeys(modes))
    if len(modes) == 1:
        return check(pattern, flags, modes[0], prove, fix, budget_s)
    static = [check(pattern, flags, mode, prove=False, fix=False, budget_s=budget_s)
              for mode in modes]
    worst = max(static, key=_danger)
    if worst.verdict is not Verdict.CAN_HANG or not (prove or fix):
        return worst
    return check(pattern, flags, worst.mode, prove, fix, budget_s)


def rank_pumps(pumps: Iterable[Pump]) -> tuple[Pump, ...]:
    """Order pumps from the steepest expected growth to the gentlest.

    Exponential beats any polynomial; a higher degree beats a lower one; at
    equal growth a shorter pump wins because it gains more repetitions, and
    so more backtracking, per input character.
    """
    def steepness(pump: Pump):
        is_polynomial = pump.kind != "exponential"
        return (is_polynomial, -(pump.degree or 0), len(pump.pump))
    return tuple(sorted(pumps, key=steepness))


def validate_arguments(pattern: str, mode: str, budget_s: float) -> None:
    """Raise ValueError (PatternTooLong for size) for arguments check() refuses."""
    if not isinstance(pattern, str):
        raise TypeError(f"pattern must be str, not {type(pattern).__name__}")
    if len(pattern) > MAX_PATTERN_CHARS:
        raise PatternTooLong(
            f"pattern is {len(pattern):,} characters; hangproof analyses at most "
            f"{MAX_PATTERN_CHARS:,}")
    if mode not in MODES:
        raise ValueError(f"mode must be one of {', '.join(MODES)}, not {mode!r}")
    if not (math.isfinite(budget_s) and 0 < budget_s <= MAX_BUDGET_S):
        raise ValueError(f"budget must be above 0 and at most {MAX_BUDGET_S:g} seconds")


def _compile_error(pattern: str, flags: int) -> str | None:
    """Ask CPython's own compiler whether this is a regex at all.

    re.compile is the authority: some errors (a variable-width look-behind,
    incompatible flags) are only raised after parsing, so our parser alone
    would accept patterns that can never run.
    """
    try:
        re.compile(pattern, flags)
    except re.error as exc:
        return f"not a Python regular expression: {exc}"
    except (ValueError, TypeError, OverflowError) as exc:
        return f"re.compile refuses it: {exc}"
    except RecursionError:
        return "re.compile refuses it: nesting exceeds Python's recursion limit"
    return None


def _prove_steepest(pattern: str, flags: int, mode: str, ranked: tuple[Pump, ...],
                    budget_s: float) -> tuple[tuple[Pump, ...], Proof]:
    """Measure pumps steepest first and stop at the first proven hang.

    A pump that is steepest on paper can still stay fast in the real engine
    (sre's own optimisations cut some paths), so a failed proof falls back to
    the next pump. When none is proven, the steepest one's curve is kept: it
    is the honest evidence of how close it came.
    """
    attempts: list[tuple[Pump, Proof]] = []
    # One time budget for all attempts together, so trying three pumps can
    # never take three times the longest single proof.
    give_up_at = time.monotonic() + proving.PROOF_DEADLINE_S
    for pump in ranked[:MAX_PUMPS_TO_PROVE]:
        remaining = give_up_at - time.monotonic()
        if remaining <= 0:
            break
        proof = proving.prove(pattern, flags, mode, pump, budget_s=budget_s, deadline_s=remaining)
        attempts.append((pump, proof))
        if proof.proven:
            break
    shown_pump, shown_proof = attempts[-1] if attempts[-1][1].proven else attempts[0]
    others = tuple(pump for pump in ranked if pump is not shown_pump)
    return (shown_pump, *others), shown_proof


def _danger(result: Result) -> tuple[int, float]:
    """Sort key: which of several static results deserves the user's attention most."""
    order = (Verdict.SAFE, Verdict.INVALID, Verdict.UNSUPPORTED, Verdict.CAN_HANG)
    if not result.pumps:
        return order.index(result.verdict), 0.0
    steepest = result.pumps[0]
    growth = math.inf if steepest.kind == "exponential" else float(steepest.degree or 0)
    return order.index(result.verdict), growth


def _unproven_note(budget_s: float) -> str:
    return (f"no tried attack made re run past {budget_s:g} s within the input cap: "
            "it can hang in principle, but the hang is not proven")
