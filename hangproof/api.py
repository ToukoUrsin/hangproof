"""The one-call pipeline: analyse a pattern, prove the worst attack, suggest a fix.

Each stage lives in its own module; this one only decides the order, what
counts as a verdict, and what the user is told when a stage cannot answer.
"""
from __future__ import annotations

import math
import re
import shlex
from collections.abc import Iterable
from dataclasses import dataclass, replace

from . import ambiguity, fix, prove, sweep, syntax
# MODES is re-exported: callers of check() pick a mode from api.MODES.
from .model import EXPONENTIAL, FINITE, MODES, Notation, Proof, Pump, Result, Verdict
from .attacks import NO_FAILING_ENDING_NOTE
from .notation import Hint, notation_hint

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
          fix: bool = True, budget_s: float = 1.0, pasted: bool = False,
          target_python: tuple[int, int] | None = None) -> Result:
    """Decide whether ``re.<mode>(pattern, s, flags)`` can hang, and prove it.

    The verdict is HANGS_PROVEN only when a measured run of CPython's re took
    longer than ``budget_s``; a static finding alone is CAN_HANG. Result.pumps
    keeps the analysis' order, except that the pump the proof measured (if
    any) is moved to the front, so pumps[0] is always the attack to show.

    pasted says a person typed or pasted the pattern (the CLI, the web page),
    so it may still wear source notation such as JavaScript's /.../. The
    verdict, exit code, proof and fix are always for the pattern as typed;
    the regex it probably wraps gets a note and Result.notation, with its own
    static verdict and the command that checks it (reporting the worse of
    the two once made '^(?:\\.|[^\\"])*"' HANGS, with a fix that
    changes what the typed pattern matches). A scan passes False: a literal
    in code is exactly what runs.

    target_python (major, minor) is the oldest Python a suggested rewrite
    must compile on (None: the running interpreter, so no limit); the
    verdict and proof do not depend on it.
    """
    validate_arguments(pattern, mode, budget_s)
    as_given = _check(pattern, flags, mode, run_proof=prove,
                      find_fix=fix and target_python is None, budget_s=budget_s)
    if fix and target_python is not None:
        as_given = add_fix(as_given, target_python)
    hint = notation_hint(pattern) if pasted else None
    if hint is None:
        return as_given
    return _with_hint(as_given, hint, flags, mode, budget_s)


def _with_hint(as_given: Result, hint: Hint, flags: int, mode: str, budget_s: float) -> Result:
    """as_given with a note on the other reading: its static verdict and how to check it."""
    meant_flags = flags | hint.flags
    meant = _check(hint.meant, meant_flags, mode, run_proof=False, find_fix=False,
                   budget_s=budget_s)
    command = notation_command(hint.meant, meant_flags, mode)
    note = (f"{hint.note}; this report is for the pattern as typed; that other reading is "
            f"{meant.verdict.value} by static analysis alone")
    notation = Notation(hint.meant, meant_flags, meant.verdict, command)
    return replace(as_given, notes=(note, *as_given.notes), notation=notation)


_FLAG_LETTERS = (("A", re.ASCII), ("I", re.IGNORECASE), ("M", re.MULTILINE), ("S", re.DOTALL),
                 ("X", re.VERBOSE))


def notation_command(pattern: str, flags: int, mode: str) -> str:
    """The command line that checks pattern itself."""
    letters = "".join(letter for letter, bit in _FLAG_LETTERS if flags & bit)
    return (f"python3 -m hangproof check --mode {mode}"
            f"{' --flags ' + letters if letters else ''} -- {shlex.quote(pattern)}")


def _check(pattern: str, flags: int, mode: str, run_proof: bool, find_fix: bool,
           budget_s: float) -> Result:
    return _never_safe_unless_analysed(
        _measured(pattern, flags, mode, run_proof, find_fix, budget_s))


def _never_safe_unless_analysed(result: Result) -> Result:
    r"""SAFE only when every construct was analysed. A part the analysis
    could not follow (a backreference, a conditional, a stopped analysis)
    may hide a hang that no attack we tried reaches, so the verdict is then
    UNSUPPORTED, even when the attacks measured stayed linear: ((a+)+)\2
    was called SAFE because its pump's attack matched, while \2 was never
    analysed. A measured hang (HANGS_PROVEN) and a static finding
    (CAN_HANG) stand as they are: they already say it is not safe."""
    if result.verdict is Verdict.SAFE and result.unsupported:
        return replace(result, verdict=Verdict.UNSUPPORTED)
    return result


def _measured(pattern: str, flags: int, mode: str, run_proof: bool, find_fix: bool,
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
        if analysis.unsupported:
            return replace(base, verdict=Verdict.UNSUPPORTED)
        # Without a repeat or an alternation nothing can backtrack: no sweep to run.
        if not run_proof or ambiguity.STRAIGHT_NOTE in analysis.notes:
            return base
        return _swept(base, pattern, flags, mode, find_fix, budget_s)

    # The analysis already orders pumps (exponential first, higher degree first,
    # attacks that make the match fail before those that do not); keep it.
    ranked = tuple(analysis.pumps)
    notes: list[str] = list(analysis.notes)
    proof = None
    if run_proof:
        ranked, proof = _prove_steepest(pattern, flags, mode, ranked, budget_s)
        harmless = _why_harmless(pattern, flags, mode, ranked, proof)
        if harmless is not None:
            return _harmless_or_swept(base, pattern, flags, mode, ranked, proof, find_fix,
                                      budget_s, harmless)
        if not proof.proven:
            # The analysis' attacks did not pass the budget: the sweep's generic
            # ones may, before the verdict settles on an unproven CAN_HANG.
            found = sweep.sweep(pattern, flags, mode, budget_s)
            notes.append(found.note)
            if found.proof is not None and found.proof.proven:
                return _with_fix(base, pattern, flags, mode, (found.pump, *ranked), found.proof,
                                 notes, find_fix)
            notes.append(_unproven_note(budget_s))
    else:
        notes.append("proof not run: this is a static finding only")
    return _with_fix(base, pattern, flags, mode, ranked, proof, notes, find_fix)


# The verdict for a loop that is ambiguous on paper but harmless in the engine.
NO_FAILING_ENDING = ("an ambiguous loop exists, but no input makes the match fail after it, "
                     "and measured runs stay linear up to 100,000 characters")
# The same for loops that are counted repeats: their work at each start is
# bounded by the count, so the whole stays linear, as measured.
BOUNDED_AND_LINEAR = ("every ambiguous loop found is a counted repeat, so the work at each start "
                      "is bounded by its count, and measured runs stay linear up to 100,000 "
                      "characters")
# Each reported attack is run at about this length to see whether the match succeeds:
# long enough to go round the loop many times, short enough to stay cheap.
MATCH_CHECK_CHARS = 1_000
MATCH_CHECK_CPU_S = 0.1
# The parent's wall-clock kill, a safety net behind the child's CPU limit:
# generous, since on a loaded machine a child gets a small share of a CPU,
# and a kill here would keep a harmless loop from being called safe.
MATCH_CHECK_WALL_S = 20.0


def _why_harmless(pattern: str, flags: int, mode: str, ranked: tuple[Pump, ...],
                  proof: Proof) -> str | None:
    r"""Why the pumps cannot hang re, when the measurement agrees: the proof
    stayed linear to the input cap, and every pump is bounded by a counted
    repeat ((?:a|b){1000}c: about 0.4 s of CPU at 100,000 characters,
    doubling with the input, which a degree-2 label contradicted) or every
    attack matches (see _every_attack_matches). None if neither holds."""
    if not _stays_linear(proof):
        return None
    if all(pump.bound is not None for pump in ranked):
        return BOUNDED_AND_LINEAR
    if _every_attack_matches(pattern, flags, mode, ranked):
        return NO_FAILING_ENDING
    return None


def _harmless_or_swept(base: Result, pattern: str, flags: int, mode: str,
                       ranked: tuple[Pump, ...], proof: Proof, find_fix: bool,
                       budget_s: float, harmless: str = NO_FAILING_ENDING) -> Result:
    r"""SAFE, without a fix, for pumps whose attacks all match and whose
    proof stayed linear, once the sweep's generic attacks agree; a hang the
    sweep proves is reported instead, and a mere suspicion keeps CAN_HANG.

    A backtracking blow-up needs a match that fails after the loop: while
    some way through succeeds, re stops at the first one. ^(\s|.)*$ is
    ambiguous on every string and matches every string, in linear time.
    """
    found = sweep.sweep(pattern, flags, mode, budget_s)
    if found.pump is None:
        stays = f"{harmless} ({_measured_at_cap(proof)})"
        return _unless_unfinished(replace(base, notes=(*base.notes, stays, found.note)), found)
    notes = [*base.notes, found.note]
    if found.proof.proven:
        return _with_fix(base, pattern, flags, mode, (found.pump, *ranked), found.proof, notes,
                         find_fix)
    notes.append(_unproven_note(budget_s))
    return _with_fix(base, pattern, flags, mode, ranked, proof, notes, find_fix)


def _stays_linear(proof: Proof) -> bool:
    r"""Whether an unproven proof ran to the input cap without growing
    super-linearly: its last doubling grew less than sweep.SUPERLINEAR_RATIO,
    or its longest run was too fast to time at all.

    Runs too fast to time say little about growth, so a timed longest run
    is compared with a timed run at half its length or less; only when there
    is none, with the untimed one there. Proof times are CPU time, smaller
    than the wall time they replaced: \A(?:\w+\W*){2,}\Z costs 1.2 ms at
    100,000 characters and about half that at 50,000, under the floor.
    """
    if proof.proven or proof.stopped or not proof.curve:
        return False
    longer, later = max(proof.curve)
    # The prover stops growing n only when the next step would pass the cap.
    if 2 * longer <= prove.CAP_CHARS:
        return False
    if later < prove.NOISE_FLOOR_S:
        return True
    shorter_runs = [(chars, seconds) for chars, seconds in proof.curve
                    if chars * 2 <= longer and seconds > 0]
    halves = ([(chars, seconds) for chars, seconds in shorter_runs
               if seconds >= prove.NOISE_FLOOR_S] or shorter_runs)
    if not halves:
        return False
    shorter, earlier = max(halves)
    per_doubling = (later / earlier) ** (math.log(2) / math.log(longer / shorter))
    return per_doubling < sweep.SUPERLINEAR_RATIO


def _every_attack_matches(pattern: str, flags: int, mode: str, pumps: tuple[Pump, ...]) -> bool:
    """Whether re.<mode> succeeds, measured in a child process, on every
    pump's attack: then no reported attack makes the match fail after the
    loop. A fixed (finite) attack is confirmed by its count of parses
    whether or not it matches, so it never counts as harmless."""
    if any(pump.kind == FINITE for pump in pumps):
        return False
    texts = [pump.attack(max(1, MATCH_CHECK_CHARS // len(pump.pump))) for pump in pumps]
    with prove.ChildMatcher() as child:
        runs = child.run(pattern, flags, mode, texts, MATCH_CHECK_WALL_S,
                         cpu_limit_s=MATCH_CHECK_CPU_S)
    return len(runs) == len(texts) and all(run.answered and run.regs is not None for run in runs)


def _measured_at_cap(proof: Proof) -> str:
    chars, seconds = max(proof.curve)
    return f"{seconds * 1000:.3g} ms at {chars:,} characters"


def _swept(base: Result, pattern: str, flags: int, mode: str, find_fix: bool,
           budget_s: float, clock: prove.CpuAllowance | None = None) -> Result:
    """A SAFE verdict measured before it stands: the generic attacks of the
    sweep, and the steepest one that grows, proved and reported as such.
    clock, when given, is a screening allowance shared with other sweeps."""
    found = sweep.sweep(pattern, flags, mode, budget_s, clock=clock)
    notes = [*base.notes, found.note]
    if found.pump is None:
        return _unless_unfinished(replace(base, notes=tuple(notes)), found)
    if not found.proof.proven:
        notes.append(_unproven_note(budget_s))
    return _with_fix(base, pattern, flags, mode, (found.pump,), found.proof, notes, find_fix)


# The unsupported entry of a SAFE verdict whose confirming sweep did not finish.
SWEEP_UNFINISHED = ("the measured sweep that confirms SAFE did not finish, so the pattern is "
                    "not called safe")


def _unless_unfinished(result: Result, found: sweep.Sweep) -> Result:
    r"""result as it is, unless the sweep that would confirm its SAFE was cut
    short: then it is not fully analysed (the demo once called
    (?<!^\s)^\s*\#.*$ safe with its sweep unfinished, and it hangs)."""
    if found.finished:
        return result
    return unfinished_sweep(result)


def unfinished_sweep(result: Result) -> Result:
    """result with its SAFE withdrawn because no finished sweep confirms it."""
    if result.verdict is not Verdict.SAFE:
        return result
    return replace(result, verdict=Verdict.UNSUPPORTED,
                   unsupported=(*result.unsupported, SWEEP_UNFINISHED))


def _with_fix(base: Result, pattern: str, flags: int, mode: str, ranked: tuple[Pump, ...],
              proof: Proof | None, notes: list[str], find_fix: bool,
              target_python: tuple[int, int] | None = None) -> Result:
    """The verdict for a pattern that can hang, with a verified rewrite if asked."""
    suggestion = None
    if find_fix:
        # Verify the fix at the length that hung, so "now fast" is measured on
        # the very input that proved the hang.
        measured = proof is not None and proof.curve
        attack_chars = proof.curve[-1][0] if measured else fix.DEFAULT_ATTACK_CHARS
        found = fix.search(pattern, flags, mode, ranked, attack_chars=attack_chars,
                           target_python=target_python)
        suggestion = found.fix
        if suggestion is None:
            notes.append("no rewrite found that hangproof could verify")
        if found.note:
            notes.append(found.note)
    verdict = Verdict.HANGS_PROVEN if proof is not None and proof.proven else Verdict.CAN_HANG
    if verdict is Verdict.HANGS_PROVEN:
        # a measured hang shows the matcher did backtrack: a note that no
        # failing ending was found in the model would only contradict it
        notes = [note for note in notes if not note.startswith(NO_FAILING_ENDING_NOTE)]
    return replace(base, verdict=verdict, pumps=ranked, proof=proof, fix=suggestion,
                   notes=tuple(notes))


def add_fix(result: Result, target_python: tuple[int, int] | None = None) -> Result:
    """result, measured without a fix search, with the fix search run now.

    For a caller that showed the measured verdict first and asks for the fix
    afterwards (the demo page): the pumps and the proof are reused, so the
    proof is not run twice. Results that cannot hang, or already have a fix,
    are returned unchanged.
    """
    if result.verdict not in (Verdict.CAN_HANG, Verdict.HANGS_PROVEN) or result.fix is not None:
        return result
    return _with_fix(result, result.pattern, result.flags, result.mode, result.pumps,
                     result.proof, list(result.notes), find_fix=True, target_python=target_python)


def check_worst(pattern: str, flags: int, modes: Iterable[str], prove: bool = True,
                fix: bool = True, budget_s: float = 1.0,
                target_python: tuple[int, int] | None = None) -> Result:
    """Check one pattern under several call modes and return the most dangerous result.

    No mode is the worst case for every pattern: search tries every start
    position, but fullmatch cannot stop at the first accepting state, so
    ``(a|a)*`` is instant under search and exponential under fullmatch.
    Every mode is analysed statically (cheap); only the worst is proved.
    """
    modes = tuple(dict.fromkeys(modes))
    if len(modes) == 1:
        return check(pattern, flags, modes[0], prove, fix, budget_s, target_python=target_python)
    static = [check(pattern, flags, mode, prove=False, fix=False, budget_s=budget_s)
              for mode in modes]
    worst = max(static, key=_danger)
    if prove and all(result.verdict is Verdict.SAFE for result in static):
        swept = _worst_swept(pattern, flags, static, fix and target_python is None, budget_s)
        return add_fix(swept, target_python) if fix and target_python is not None else swept
    if worst.verdict is not Verdict.CAN_HANG or not (prove or fix):
        return worst
    return check(pattern, flags, worst.mode, prove, fix, budget_s, target_python=target_python)


def _worst_swept(pattern: str, flags: int, static: list[Result], find_fix: bool,
                 budget_s: float) -> Result:
    """Every mode SAFE on paper: sweep each, search first (it tries every start,
    so it is where a missed pump most often shows), within one shared
    screening budget, and return the most dangerous result."""
    ordered = sorted(static, key=lambda result: result.mode != "search")
    shared = prove.CpuAllowance(sweep.SHARED_SWEEP_DEADLINE_S)
    swept = []
    for result in ordered:
        if shared.in_time():
            swept.append(_swept(result, pattern, flags, result.mode, find_fix, budget_s,
                                clock=shared))
        else:
            # no allowance left to sweep this mode: its SAFE is unconfirmed
            swept.append(unfinished_sweep(result))
    return max(swept, key=_danger)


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
    check_budget(budget_s)


def check_budget(budget_s: float) -> None:
    """Raise ValueError unless budget_s is a time budget check() accepts."""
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
    # Counted in CPU seconds, as each proof counts its own (see prove.CpuAllowance).
    allowance = prove.CpuAllowance(prove.PROOF_DEADLINE_S)
    for pump in ranked[:MAX_PUMPS_TO_PROVE]:
        remaining = allowance.left()
        if remaining <= 0:
            break
        proof = prove.prove(pattern, flags, mode, pump, budget_s=budget_s, deadline_s=remaining)
        allowance.spend([_Spent(proof.spent_s)])
        attempts.append((pump, proof))
        if proof.proven:
            break
    if not attempts[-1][1].proven:
        repeated = _repeated_block(pattern, flags, mode, ranked[0], budget_s)
        if repeated is not None:
            return (repeated[0], *ranked), repeated[1]
    shown_pump, shown_proof = attempts[-1] if attempts[-1][1].proven else attempts[0]
    others = tuple(pump for pump in ranked if pump is not shown_pump)
    return (shown_pump, *others), shown_proof


# Pump counts tried for one bounded block (see _repeated_block), and the CPU a
# block must cost before copies of it are worth proving.
BLOCK_COUNTS = (4, 8, 12, 16, 20, 24, 28, 32)
BLOCK_FLOOR_S = 0.01


def _repeated_block(pattern: str, flags: int, mode: str, pump: Pump,
                    budget_s: float) -> tuple[Pump, Proof] | None:
    """A fixed attack made of copies of the pump's costliest bounded try, when
    the pump's own growth was cut short and its proof failed.

    An assertion can bound how far one try reads: in (?=a{0,20}b)(a+)+$ the
    lookahead lets (a+)+ start only within 20 a's of a b, so more a's stop
    the growth, yet 'a' * 20 + 'b' costs 0.3 s of CPU and re.search tries it
    again at every copy. The block is the prefix, the
    pump repeated, then the suffix; the costliest one is repeated until the
    copies should pass the budget, and that fixed attack is proved."""
    if pump.kind == FINITE or not pump.suffix:
        return None
    best = None
    with prove.ChildMatcher() as child:
        for count in BLOCK_COUNTS:
            block = pump.prefix + pump.pump * count + pump.suffix
            run = child.run(pattern, flags, mode, [block], 10 * budget_s,
                            cpu_limit_s=budget_s)[0]
            if run.crashed or run.error:
                break
            if best is None or run.cost > best[1]:
                best = (block, run.cost)
            if run.timed_out:
                break
    if best is None or best[1] < BLOCK_FLOOR_S:
        return None
    block, cost = best
    copies = max(1, min(math.ceil(2 * budget_s / cost), prove.CAP_CHARS // len(block)))
    fixed = Pump(FINITE, None, block * copies, "", "",
                 f"{pump.where}, one bounded try repeated: an assertion stops each try "
                 f"early, and every copy is a try again")
    proof = prove.prove(pattern, flags, mode, fixed, budget_s=budget_s)
    return (fixed, proof) if proof.proven else None


@dataclass(frozen=True)
class _Spent:
    """CPU a finished proof spent, in the shape CpuAllowance.spend counts."""
    cost: float


def _danger(result: Result) -> tuple[int, float]:
    """Sort key: which of several results deserves the user's attention most."""
    order = (Verdict.SAFE, Verdict.INVALID, Verdict.UNSUPPORTED, Verdict.CAN_HANG,
             Verdict.HANGS_PROVEN)
    if not result.pumps:
        return order.index(result.verdict), 0.0
    steepest = result.pumps[0]
    growth = math.inf if steepest.kind == EXPONENTIAL else float(steepest.degree or 0)
    return order.index(result.verdict), growth


def _unproven_note(budget_s: float) -> str:
    return (f"no tried attack made re run past {budget_s:g} s within the input cap: "
            "it can hang in principle, but the hang is not proven")
