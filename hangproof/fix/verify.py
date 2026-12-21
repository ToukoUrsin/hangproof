"""The evidence behind every suggested rewrite.

A rewrite is only offered with three measurements, all made in a child
process (prove.ChildMatcher) so that a runaway match can be killed:

* the attack that hung must now run in under FAST_S, at the length that hung;
* old and new must give the same answer (match or not, span, and every
  group's span when the groups are unchanged) on at least MIN_DECIDED
  generated strings; the shortest disagreement becomes the counterexample.
  The same comparison is then made for the other ways code calls a regex
  (another mode, finditer, a search from a later position), and the fix
  records which of them it holds for: a rewrite verified for re.search is
  not automatically a drop-in for findall or sub;
* what a fresh static analysis still finds in the rewrite (its residual) is
  timed at a length where it is not noise, so a rewrite that only defuses the
  measured attack never reads as linear, and rewrites can be ranked; when
  the analysis finds nothing, the measured sweep's generic attacks must
  find nothing either before the residual reads "safe".
"""
from __future__ import annotations

import math
import re
import time
from dataclasses import dataclass, replace
from functools import partial

from .. import ambiguity, sweep
from ..generate import sample
from ..model import EXPONENTIAL, FINITE, Fix, FixStep, Pump
from ..prove import CALLS, CAP_CHARS, ChildMatcher, MatchRun, prove
from .tree import describe_step

# All limits below are on a call's CPU time, which does not stretch when
# other programs load the machine, so the same calls hit them anywhere.
FAST_S = 0.010
ATTACK_TIMEOUT_S = 0.5
# The fastest of a few runs: the minimum is the run least disturbed by
# whatever else the machine was doing.
ATTACK_REPEATS = 3
# A test string is short, so an answer slower than this means heavy
# backtracking: the original's answer is then unknown, and a rewrite that
# slow is not a fix.
SAMPLE_TIMEOUT_S = 0.1
# The parent's wall-clock kill, as a multiple of a call's CPU limit. On POSIX
# the child's own CPU timer stops a call first, unless the machine gives it
# less than this share of a CPU; elsewhere this kill is what stops a runaway.
WALL_SAFETY_FACTOR = 20
# A rewrite is only called verified when the original answered on all but
# this share of the test strings; otherwise the comparison proves too little.
UNANSWERED_SHARE_ALLOWED = 0.1
# After this many timeouts of the original in one batch, its longer test
# strings are left unanswered: each timeout costs SAMPLE_TIMEOUT_S.
ORIGINAL_TIMEOUTS_ALLOWED = 20
# Fewer decided strings than this are too little evidence to call a rewrite verified.
MIN_DECIDED = 2_000
# A rewrite that only the test vouches for (a step that is tested, not proven)
# needs this many times the evidence, drawn from a wider sample.
UNPROVEN_FACTOR = 3
UNPROVEN_SAMPLES = 8_000
# Strings compared per child call: small enough to stop soon after the first
# disagreement, large enough that the pipe is not the cost.
COMPARE_CHUNK = 500
# Every way the comparison is made, and how a report names a missing one.
# match and fullmatch from a later pos are checked once the timing child can
# make those calls (prove.CALLS); a use the scan cannot trace needs them all.
_FROM_SHAPES = tuple(shape for shape in ("match_from", "fullmatch_from") if shape in CALLS)
CALL_SHAPES = ("search", "match", "fullmatch", "finditer", "search_from") + _FROM_SHAPES
SHAPE_WORDS = {"search": "re.search", "match": "re.match", "fullmatch": "re.fullmatch",
               "finditer": "finditer/findall/sub/split", "search_from": "a search from a later pos",
               "match_from": "a match from a later pos",
               "fullmatch_from": "a fullmatch from a later pos"}
# The shapes whose answer is one result per start position.
_PER_POSITION = ("finditer", "search_from", "match_from", "fullmatch_from")
# Attacks the analysis still finds in a rewrite are timed at least this long:
# at the few hundred characters where an exponential original hangs, a
# quadratic residual still looks instant.
RESIDUAL_ATTACK_CHARS = 50_000
# The hang check's proof of a rewrite stops after this long, so that one slow
# candidate cannot use up the whole search's safety net.
HANG_PROOF_DEADLINE_S = 20.0
# A run this slow is not noise, so it is not repeated.
CLEARLY_SLOW_S = 0.1
# Residual times under a millisecond, or within a factor of two of each
# other, are noise when two rewrites are ranked.
RESIDUAL_FLOOR_S = 0.001
NOISE_FACTOR = 2.0
# Besides the strings shaped by the original pattern, one in this many comes
# from the rewrite's own tree, to catch strings only the rewrite matches.
OWN_SAMPLES_SHARE = 5


@dataclass(frozen=True)
class Residual:
    """What a fresh analysis still finds in a rewrite, and what it costs.

    text: "safe", "not fully analysed: ...", or the steepest pump left with
    its measured time. seconds: the slowest measured attack (infinite when
    the analysis could not finish). degree: 0 when safe, k for a polynomial
    pump, infinite for an exponential one or an unfinished analysis.
    """

    text: str
    seconds: float
    degree: float
    # The attack whose time this is, which the hang check proves further.
    pump: Pump | None = None
    # The constructs a fresh analysis of the rewrite could not analyse.
    unanalysed: tuple[str, ...] = ()

    def outranks(self, other: Residual) -> bool:
        """Whether this residual makes a better fix than other's.

        Measured time decides when it differs clearly; within noise (both
        under a millisecond, within a factor of two, or both stopped at the
        time limit) the lower static degree decides, since it says how the
        time grows beyond the length we measured.
        """
        if self._clearly_faster(other):
            return True
        if other._clearly_faster(self):
            return False
        return self.degree < other.degree

    def _clearly_faster(self, other: Residual) -> bool:
        return other.seconds > RESIDUAL_FLOOR_S and self.seconds * NOISE_FACTOR < other.seconds


class _Tally:
    """Old and new answers compared on test strings for one call shape."""

    def __init__(self, shape: str, total: int):
        self.shape, self.total = shape, total
        self.agreed = 0
        self.unanswered = 0
        self.differing: list[tuple[str, MatchRun, MatchRun]] = []

    def add(self, text: str, old: MatchRun, new: MatchRun, same_groups: bool) -> None:
        if not old.answered or new.error:
            return   # the original's answer is unknown (too slow, or re raised), or the new one is
        visible = (_visible(old, same_groups, self.shape), _visible(new, same_groups, self.shape))
        if not new.timed_out and visible[0] == visible[1]:
            self.agreed += 1
        else:
            self.differing.append((text, old, new))

    def shortfall(self, minimum: int) -> str | None:
        """Why the agreement is too little evidence, or None when it is enough."""
        if self.unanswered > UNANSWERED_SHARE_ALLOWED * self.total:
            return (f"the original gave no answer within {SAMPLE_TIMEOUT_S:g} s of CPU time on "
                    f"{self.unanswered} of {self.total} test strings, so only {self.agreed} "
                    "could be compared")
        if self.agreed < minimum:
            return f"checked on {self.agreed:,} strings (below the {minimum:,} minimum)"
        return None

    def counterexample(self, same_groups: bool) -> tuple[str, str]:
        """The shortest differing text (the easiest to check by hand) and the difference."""
        text, old, new = min(self.differing, key=lambda case: len(case[0]))
        return text, (f"on the counterexample the original gives {_describe(old, same_groups)}, "
                      f"the rewrite gives {_describe(new, same_groups)}")


# A test string the original was not asked about counts as unanswered.
_UNANSWERED = MatchRun(0.0, None, timed_out=True)


class SearchStopped(Exception):
    """The fix search reached a limit; the current candidate's evidence is incomplete."""


class OutOfWork(SearchStopped):
    """The work limit: strings run in the child. It falls at the same point of
    the search on every machine, so the same input gets the same fix."""


class OutOfTime(SearchStopped):
    """The wall-clock safety net, reached only on a very slow or busy machine."""



class Verifier:
    """Checks candidate rewrites of one pattern against the same evidence.

    Each string run in the child counts as one unit of work; past work_limit
    units the next measurement raises OutOfWork, the same point on every
    machine. Every measurement also stops at deadline (a time.monotonic()
    value), the safety net, and then raises OutOfTime. Either way no
    half-measured result is reported.
    """

    def __init__(self, pattern: str, flags: int, mode: str, pumps: tuple[Pump, ...],
                 samples: int, seed: int, attack_chars: int, child: ChildMatcher,
                 deadline: float = math.inf, work_limit: float = math.inf):
        self.pattern, self._flags, self._mode = pattern, flags, mode
        self._pumps, self._samples, self._seed = pumps, samples, seed
        self._attack_chars = attack_chars
        self._child = child
        self._deadline = deadline
        self._work_limit = work_limit
        self.work = 0
        self._texts = sample(pattern, flags, samples, seed, pumps)
        self._check_time()
        self._groups = re.compile(pattern, flags).groups
        self._old_runs: dict[tuple[str, str], MatchRun] = {}
        self._old_timeouts: dict[str, int] = {}
        self._wide: list[str] | None = None

    def check(self, candidate: str, steps: tuple[FixStep, ...]) -> Fix | None:
        """The candidate's Fix, or None if it fails to compile or an attack is still slow."""
        try:
            same_groups = re.compile(candidate, self._flags).groups == self._groups
        except re.error:
            return None
        attack_seconds = self._attack_seconds(candidate)
        if attack_seconds is None:
            return None
        exact = all(step.exact for step in steps)
        minimum = MIN_DECIDED if exact else UNPROVEN_FACTOR * MIN_DECIDED
        base = self._texts if exact else self._wide_texts()
        own_count = max(1, len(base) // OWN_SAMPLES_SHARE)
        own = sample(candidate, self._flags, own_count, self._seed, self._pumps)
        # Shortest first: the first disagreement found is then the shortest
        # counterexample, and comparing can stop there.
        texts = self._decidable(sorted(dict.fromkeys(base + own), key=len))
        tally = self._tally(candidate, texts, self._mode, same_groups)
        how = "; ".join(describe_step(step) for step in steps)
        fix = Fix(candidate, how, attack_seconds, tally.agreed, len(tally.differing), steps=steps,
                  evidence=describe_evidence(exact, tally.agreed))
        if tally.differing:
            text, difference = tally.counterexample(same_groups)
            return replace(fix, how=f"{how}; NOT equivalent: {difference}", counterexample=text)
        shortfall = tally.shortfall(minimum)
        if shortfall is not None:
            # Too little evidence to vouch for the rewrite: the counts stay
            # the real ones, and the reason makes it unverified.
            return replace(fix, how=f"{how}; not verified: {shortfall}", shortfall=shortfall)
        shapes = (self._mode,) + tuple(
            shape for shape in CALL_SHAPES
            if shape != self._mode and self._holds(candidate, texts, shape, same_groups, minimum))
        return replace(fix, how=how + _shapes_note(shapes), verified_for=shapes)

    def _decidable(self, texts: list[str]) -> list[str]:
        """texts (shortest first) with every text as long as the shortest one
        the original could not answer cut below that length, its start and
        its end kept and the middle left out.

        The generated strings of a pattern that blows up on its own runs
        ((x+x+)+y) soon pass the length where the original answers within
        SAMPLE_TIMEOUT_S; comparing on those would leave most of the
        evidence undecided. The cut strings keep how the long ones begin and
        end, and the original really answers them: every comparison is still
        a decided one, none is skipped.
        """
        decidable: dict[str, None] = {}
        limit = math.inf
        for start in range(0, len(texts), COMPARE_CHUNK):
            chunk = [text if len(text) < limit else _cut_below(text, limit)
                     for text in texts[start:start + COMPARE_CHUNK]]
            chunk = [text for text in dict.fromkeys(chunk) if text not in decidable]
            for text, run in zip(chunk, self._old(chunk, self._mode)):
                if run.timed_out and not run.crashed:
                    limit = min(limit, len(text))
            decidable.update(dict.fromkeys(chunk))
        return sorted(decidable, key=len)

    def _holds(self, candidate: str, texts: list[str], shape: str, same_groups: bool,
               minimum: int) -> bool:
        """Whether the rewrite gives the same result as the original when called as shape."""
        tally = self._tally(candidate, texts, shape, same_groups)
        return not tally.differing and tally.shortfall(minimum) is None

    def _wide_texts(self) -> list[str]:
        """The original's sample for rewrites that are tested, not proven:
        UNPROVEN_FACTOR times the usual size, up to UNPROVEN_SAMPLES strings
        (the seeded sample grows, so the usual texts are its first part)."""
        if self._wide is None:
            count = max(self._samples, min(UNPROVEN_FACTOR * self._samples, UNPROVEN_SAMPLES))
            self._wide = sample(self.pattern, self._flags, count, self._seed, self._pumps)
            self._check_time()
        return self._wide

    def _tally(self, candidate: str, texts: list[str], shape: str, same_groups: bool) -> _Tally:
        """Old and new compared on texts when both are called as shape, a
        chunk at a time, stopping after the chunk with the first disagreement:
        one is enough to reject the rewrite."""
        tally = _Tally(shape, 0)
        for start in range(0, len(texts), COMPARE_CHUNK):
            chunk = texts[start:start + COMPARE_CHUNK]
            old_runs = self._old(chunk, shape)
            # A rewrite that takes too long on a test string is no fix: stop it there.
            new_runs = self._run(candidate, chunk, SAMPLE_TIMEOUT_S, stop_at_timeout=True,
                                 method=shape)
            for text, old, new in zip(chunk, old_runs, new_runs):
                tally.add(text, old, new, same_groups)
            tally.total += len(chunk)
            tally.unanswered += sum(not run.answered for run in old_runs)
            if tally.differing:
                break
        return tally

    def residual(self, candidate: str) -> Residual:
        """What a fresh static analysis of the rewrite still finds, with the
        slowest best time the rewrite takes on the attacks it names, all
        timed at one length so that rewrites can be compared.

        A static pump can be steep on paper and still cheap in the real
        engine, so the measurement ranks rewrites first (Residual.outranks).
        """
        self._check_time()
        time_cap = min(ambiguity.TIME_SAFETY_NET_S, self._deadline - time.monotonic())
        analysis = ambiguity.analyse(candidate, self._flags, self._mode, time_cap_s=time_cap)
        self._check_time()
        chars = max(self._attack_chars, RESIDUAL_ATTACK_CHARS)
        if analysis.pumps:
            seconds, slowest_pump = self._slowest(candidate, analysis.pumps, chars)
            found, degree = _static_label(analysis.pumps[0])
            timed = self._timed_residual(candidate, found, degree, slowest_pump, seconds, chars)
            return replace(timed, unanalysed=tuple(analysis.unsupported))
        if not analysis.unsupported:
            return self._swept_residual(candidate, chars)
        # No static finding to time, so the original's own attacks are
        # timed at the same length: still a measurement rewrites can be ranked by.
        seconds, slowest_pump = self._slowest(candidate, self._pumps, chars)
        text = (f"not fully analysed: {'; '.join(analysis.unsupported)}; the original's "
                f"attack measured {_measured(seconds, chars)}")
        return Residual(text, seconds, math.inf, slowest_pump, tuple(analysis.unsupported))

    def hang_shortfall(self, candidate: str, residual: Residual) -> str | None:
        r"""Why the rewrite is not a fix although it means the same, or None:
        it still hangs by the README's definition (a run past sweep.HANG_S on
        at most the prover's input cap), proved by the prover on the
        residual's attack; or the proof stopped short of the cap, so that
        nothing vouches for it.

        Timing the residual at one length can understate it many times over
        (a quadratic rewrite at 50,000 characters is a quarter of itself at
        100,000), so a rewrite is only a fix once the same proof that found
        the hang runs to the cap without finding one in it. A residual under
        a millisecond is not proved further: even quartic growth stays far
        below a second at twice the length.

        A rewrite the analysis could not fully analyse is never vouched for
        either: the proof times only the attacks that are known, and a part
        left unanalysed can hang on another input. (A fuzzed rewrite under
        re.I with a backreference, \w((?:a++cc|\d(\d{2,5}){2,6}ba*+))+b{2}|...,
        was fast on the original's attack yet took 3.2 s on a 70-character
        string, as the original did.)
        """
        unanalysed = None
        if residual.unanalysed:
            unanalysed = ("not measured: the hang check cannot vouch for a rewrite that is not "
                          f"fully analysed ({'; '.join(residual.unanalysed)})")
        if residual.pump is None or residual.seconds < RESIDUAL_FLOOR_S:
            return unanalysed
        self._check_time()
        remaining = min(HANG_PROOF_DEADLINE_S, self._deadline - time.monotonic())
        proof = prove(candidate, self._flags, self._mode, residual.pump, budget_s=sweep.HANG_S,
                      deadline_s=remaining)
        self._check_time()
        reached = max(chars for chars, _ in proof.curve) if proof.curve else 0
        if proof.proven:
            return f"partial: defuses the found attack, still hangs at {reached:,} chars"
        # The prover only stops growing the input early when its time runs out.
        if 2 * reached <= CAP_CHARS:
            return (f"not measured: the hang check stopped at {reached:,} chars, short of the "
                    f"{CAP_CHARS:,}-char cap")
        return unanalysed

    def _swept_residual(self, candidate: str, chars: int) -> Residual:
        """The analysis found nothing; "safe" stands only if the measured
        sweep's generic attacks find nothing either, since the analysis has
        blind spots (a fuzzed rewrite it called safe ran "ab" * 10,000 past 2 s)."""
        run_batch = partial(self._run, candidate, cpu_limit_s=sweep.SCREEN_CPU_S,
                            stop_at_timeout=True)
        pump = sweep.screen(candidate, self._flags, run_batch).pump
        if pump is None:
            return Residual("safe", 0.0, 0)
        seconds = self._best_time(candidate, self._attack(pump, chars))
        _, degree = _static_label(pump)
        return self._timed_residual(candidate, f"nothing; {pump.where}", degree, pump, seconds,
                                    chars)

    def _timed_residual(self, candidate: str, found: str, degree: float, pump: Pump,
                        seconds: float, chars: int) -> Residual:
        """The residual of a pump timed at chars: its growth measured where
        it can be, which then outranks the degree the finding allows."""
        if pump.kind == FINITE:
            # A fixed input has no length to vary, so no growth can be measured.
            growth, shown_chars = None, len(self._attack(pump, chars))
        else:
            growth = self._measured_growth(candidate, pump, chars, seconds)
            shown_chars = chars
        if growth is not None:
            degree = growth   # what the real engine did outranks what the analysis allows
        return Residual(describe_residual(found, seconds, shown_chars, growth), seconds, degree,
                        pump)

    def _measured_growth(self, candidate: str, pump: Pump, chars: int,
                         seconds: float) -> float | None:
        """k in time ~ n^k, from the attack at two lengths, or None when no
        two runs fall between the noise floor and the time limit.

        A degree is never read off one point: a run under a millisecond says
        nothing about growth, and one stopped at the limit only bounds it.
        """
        if seconds < RESIDUAL_FLOOR_S:
            return None
        if seconds >= ATTACK_TIMEOUT_S:
            chars //= 2
            seconds = self._best_time(candidate, self._attack(pump, chars))
            if not RESIDUAL_FLOOR_S <= seconds < ATTACK_TIMEOUT_S:
                return None
        shorter = self._best_time(candidate, self._attack(pump, chars // 2))
        if not RESIDUAL_FLOOR_S <= shorter < ATTACK_TIMEOUT_S:
            return None
        return math.log(seconds / shorter) / math.log(2)

    def _attack_seconds(self, candidate: str) -> float | None:
        """The slowest pump's best time on the candidate, or None if any is not fast."""
        worst, _ = self._slowest(candidate, self._pumps, self._attack_chars)
        return worst if worst < FAST_S else None

    def _slowest(self, candidate: str, pumps, chars: int) -> tuple[float, Pump]:
        """The slowest best time of the candidate on the pumps' attacks at
        chars characters, and the pump whose attack took it."""
        timed = [(self._best_time(candidate, self._attack(pump, chars)), pump) for pump in pumps]
        return max(timed, key=lambda pair: pair[0])

    @staticmethod
    def _attack(pump: Pump, chars: int) -> str:
        """The pump's attack string at about chars characters (a finite pump's
        attack is fixed: its length is set by the pattern, not by chars)."""
        if pump.kind == FINITE:
            return pump.attack(0)
        n = max(1, (chars - len(pump.prefix) - len(pump.suffix)) // len(pump.pump))
        return pump.attack(n)

    def _best_time(self, candidate: str, attack: str) -> float:
        """Best of up to ATTACK_REPEATS runs, stopping at the first fast one
        or a clearly slow one. A run killed at ATTACK_TIMEOUT_S counts as
        that time; a run whose process died counts as infinitely slow. The
        time is the call's CPU time, the same on a quiet and a busy machine."""
        best = math.inf
        for _ in range(ATTACK_REPEATS):
            run = self._run(candidate, [attack], ATTACK_TIMEOUT_S)[0]
            if run.crashed or run.error:
                return math.inf   # no time was measured, so it cannot vouch for speed
            # CPU time, so that a busy machine does not turn a fast rewrite slow.
            best = min(best, run.cost)
            if best < FAST_S or best > CLEARLY_SLOW_S:
                break
        return best

    def _old(self, texts: list[str], shape: str) -> list[MatchRun]:
        """The original's runs as shape, made once per text and shared by all candidates.

        Shortest texts first, because the original is slowest on long ones:
        after ORIGINAL_TIMEOUTS_ALLOWED timeouts in one call shape the longer
        rest is left unanswered rather than costing SAMPLE_TIMEOUT_S each. In the other
        call shapes, texts the original could not answer in its own mode are
        not tried again.
        """
        missing = sorted((text for text in texts if (shape, text) not in self._old_runs), key=len)
        if shape != self._mode:
            hopeless = [text for text in missing if not self._old_runs[self._mode, text].answered]
            self._old_runs.update(((shape, text), _UNANSWERED) for text in hopeless)
            missing = [text for text in missing if (shape, text) not in self._old_runs]
        runs: list[MatchRun] = []
        while len(runs) < len(missing) and self._old_timeouts.get(shape, 0) < ORIGINAL_TIMEOUTS_ALLOWED:
            batch = self._run(self.pattern, missing[len(runs):], SAMPLE_TIMEOUT_S,
                              stop_at_timeout=True, method=shape)
            runs += batch
            self._old_timeouts[shape] = self._old_timeouts.get(shape, 0) + batch[-1].timed_out
        runs += [_UNANSWERED] * (len(missing) - len(runs))
        self._old_runs.update(((shape, text), run) for text, run in zip(missing, runs))
        return [self._old_runs[shape, text] for text in texts]

    def _run(self, pattern: str, texts: list[str], cpu_limit_s: float,
             stop_at_timeout: bool = False, method: str | None = None) -> list[MatchRun]:
        """ChildMatcher.run (in the pattern's mode unless method says
        otherwise) with a CPU limit per call, counted as work; OutOfWork or
        OutOfTime past the limits.

        Work counts the strings actually run, after the call, so it does not
        depend on how the batch was split.
        """
        if self.work >= self._work_limit:
            raise OutOfWork
        runs = self._child.run(pattern, self._flags, method or self._mode, texts,
                               WALL_SAFETY_FACTOR * cpu_limit_s, stop_at_timeout=stop_at_timeout,
                               deadline=self._deadline, cpu_limit_s=cpu_limit_s)
        self.work += len(runs)
        self._check_time()
        return runs

    def _check_time(self) -> None:
        if time.monotonic() >= self._deadline:
            raise OutOfTime


def describe_python(needs_python: str) -> str:
    """The Python a rewrite needs, worded once for the CLI, the JSON and the diff."""
    if needs_python:
        return (f"needs Python {needs_python}+ (possessive quantifiers or atomic groups); "
                "--target-python X.Y finds rewrites for an older Python")
    return "needs no newer Python than the original"


def describe_evidence(exact: bool, agreed: int) -> str:
    """What vouches for a rewrite, worded once for the CLI, the JSON and the page."""
    if exact:
        return f"every step proven by a rule; same results on {agreed:,} test strings"
    return f"tested on {agreed:,} strings, not proven by a rule"


def _cut_below(text: str, limit: int) -> str:
    """text shortened to limit - 1 characters (at least two): its first and
    last halves of that, the middle left out."""
    keep = max(2, limit - 1)
    head = keep // 2
    return text[:head] + text[len(text) - (keep - head):]


def _static_label(pump: Pump) -> tuple[str, float]:
    """The analysis's worst pump in words, and the degree it stands for."""
    if pump.kind == EXPONENTIAL:
        return EXPONENTIAL, math.inf
    if pump.kind == FINITE:
        return "finite (one fixed input, set by the pattern's size)", 0
    return f"polynomial, degree {pump.degree}", pump.degree


def describe_residual(found: str, seconds: float, chars: int, growth: float | None) -> str:
    """The residual in words, never contradicting its own measurement.

    The static label says how time could grow; the measured growth says how
    it did grow on the rewrite, and is the one given a degree. Without two
    usable measurements (too fast, or stopped at the limit) no growth is
    claimed at all.
    """
    measured = _measured(seconds, chars)
    if growth is not None:
        return f"static: {found}; measured growth ~n^{growth:.1f} ({measured})"
    if seconds >= ATTACK_TIMEOUT_S:
        return f"static: {found}; the rewrite still runs its attack for {measured}, no growth fitted"
    return f"static: {found}; its attack measured {measured}, too fast to fit a growth"


def _measured(seconds: float, chars: int) -> str:
    if seconds >= ATTACK_TIMEOUT_S:
        return f"over {ATTACK_TIMEOUT_S:g} s at {chars:,} chars"
    return f"{seconds * 1000:.3g} ms at {chars:,} chars"


def _shapes_note(shapes: tuple[str, ...]) -> str:
    """Nothing when the rewrite holds for every call shape; else which ones it does not."""
    missing = [SHAPE_WORDS[shape] for shape in CALL_SHAPES if shape not in shapes]
    if not missing:
        return ""
    return (f"; same results only for {', '.join(SHAPE_WORDS[shape] for shape in shapes)}: "
            f"not a drop-in for {', '.join(missing)}")


def _visible(run: MatchRun, with_groups: bool, shape: str):
    """What a caller can observe: no match, the span, or every group's span too
    (for finditer and search_from, that of each answer in turn)."""
    if with_groups or run.regs is None:
        return run.regs
    if shape in _PER_POSITION:
        return tuple(None if regs is None else regs[0] for regs in run.regs)
    return run.regs[0]


def _describe(run: MatchRun, with_groups: bool) -> str:
    if run.timed_out:
        return f"no answer within {SAMPLE_TIMEOUT_S:g} s of CPU time"
    if run.regs is None:
        return "no match"
    text = f"span {run.regs[0]}"
    if with_groups and len(run.regs) > 1:
        text += f", groups {list(run.regs[1:])}"
    return text
