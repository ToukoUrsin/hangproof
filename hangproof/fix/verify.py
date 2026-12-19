"""The evidence behind every suggested rewrite.

A rewrite is only offered with three measurements, all made in a child
process (prove.ChildMatcher) so that a runaway match can be killed:

* the attack that hung must now run in under FAST_S, at the length that hung;
* old and new must give the same answer (match or not, span, and every
  group's span when the groups are unchanged) on thousands of generated
  strings; the shortest disagreement becomes the counterexample;
* what a fresh static analysis still finds in the rewrite (its residual) is
  timed at a length where it is not noise, so a rewrite that only defuses the
  measured attack never reads as linear, and rewrites can be ranked.
"""
from __future__ import annotations

import math
import re
import time
from dataclasses import dataclass

from .. import ambiguity
from ..generate import sample
from ..model import Fix, Pump
from ..prove import ChildMatcher, MatchRun

FAST_S = 0.010
ATTACK_TIMEOUT_S = 0.5
# The fastest of a few runs: the minimum is the run least disturbed by
# whatever else the machine was doing.
ATTACK_REPEATS = 3
# A test string is short, so an answer slower than this means heavy
# backtracking: the original's answer is then unknown, and a rewrite that
# slow is not a fix.
SAMPLE_TIMEOUT_S = 0.1
# Once the original has timed out on this many test strings, the rest are
# left unanswered: each timeout costs SAMPLE_TIMEOUT_S, and the original is
# known to be too slow on strings of this shape.
ORIGINAL_TIMEOUTS_ALLOWED = 5
# Attacks the analysis still finds in a rewrite are timed at least this long:
# at the few hundred characters where an exponential original hangs, a
# quadratic residual still looks instant.
RESIDUAL_ATTACK_CHARS = 50_000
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


class OutOfTime(Exception):
    """The fix search reached its deadline; the evidence for the current candidate is incomplete."""


# What an unrun test string looks like next to answered ones: no answer.
_UNANSWERED = MatchRun(0.0, None, timed_out=True)


class Verifier:
    """Checks candidate rewrites of one pattern against the same evidence.

    Every measurement stops at deadline (a time.monotonic() value); a method
    that cannot finish its evidence by then raises OutOfTime rather than
    report a half-measured result.
    """

    def __init__(self, pattern: str, flags: int, mode: str, pumps: tuple[Pump, ...],
                 samples: int, seed: int, attack_chars: int, child: ChildMatcher,
                 deadline: float = math.inf):
        self.pattern, self._flags, self._mode = pattern, flags, mode
        self._pumps, self._samples, self._seed = pumps, samples, seed
        self._attack_chars = attack_chars
        self._child = child
        self._deadline = deadline
        self._texts = sample(pattern, flags, samples, seed, pumps)
        self._check_time()
        self._groups = re.compile(pattern, flags).groups
        self._old_runs: dict[str, MatchRun] = {}

    def check(self, candidate: str, how: str) -> Fix | None:
        """The candidate's Fix, or None if it fails to compile or an attack is still slow."""
        try:
            same_groups = re.compile(candidate, self._flags).groups == self._groups
        except re.error:
            return None
        attack_seconds = self._attack_seconds(candidate)
        if attack_seconds is None:
            return None
        own_count = max(1, self._samples // OWN_SAMPLES_SHARE)
        own = sample(candidate, self._flags, own_count, self._seed, self._pumps)
        self._check_time()
        texts = list(dict.fromkeys(self._texts + own))
        agreed, disagreed, counterexample, difference = self._compare(candidate, texts, same_groups)
        if difference is not None:
            how += f"; NOT equivalent: {difference}"
        elif agreed == 0:
            how += "; not verified: the original timed out on every test string"
        return Fix(candidate, how, attack_seconds, agreed, disagreed, counterexample=counterexample)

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
        if not analysis.pumps:
            if analysis.unsupported:
                # Nothing measured, so it must not outrank a measured residual.
                text = "not fully analysed: " + "; ".join(analysis.unsupported)
                return Residual(text, math.inf, math.inf)
            return Residual("safe", 0.0, 0)
        chars = max(self._attack_chars, RESIDUAL_ATTACK_CHARS)
        seconds = max(self._best_time(candidate, self._attack(pump, chars)) for pump in analysis.pumps)
        worst = analysis.pumps[0]
        if worst.kind == "exponential":
            found, degree = "exponential", math.inf
        else:
            found, degree = f"polynomial, degree {worst.degree}", worst.degree
        return Residual(describe_residual(found, seconds, chars), seconds, degree)

    def _attack_seconds(self, candidate: str) -> float | None:
        """The slowest pump's best time on the candidate, or None if any is not fast."""
        chars = self._attack_chars
        worst = max(self._best_time(candidate, self._attack(pump, chars)) for pump in self._pumps)
        return worst if worst < FAST_S else None

    @staticmethod
    def _attack(pump: Pump, chars: int) -> str:
        """The pump's attack string at about chars characters."""
        n = max(1, (chars - len(pump.prefix) - len(pump.suffix)) // len(pump.pump))
        return pump.attack(n)

    def _best_time(self, candidate: str, attack: str) -> float:
        """Best of up to ATTACK_REPEATS runs, stopping at the first fast one
        or a clearly slow one. A run killed at ATTACK_TIMEOUT_S counts as
        that time."""
        best = math.inf
        for _ in range(ATTACK_REPEATS):
            run = self._run(candidate, [attack], ATTACK_TIMEOUT_S)[0]
            best = min(best, run.seconds)
            if best < FAST_S or best > CLEARLY_SLOW_S:
                break
        return best

    def _compare(self, candidate: str, texts: list[str], same_groups: bool):
        """(agreed, disagreed, shortest differing text, how the answers differ) over texts."""
        old_runs = self._old(texts)
        # A rewrite that takes too long on a test string is no fix: stop it there.
        new_runs = self._run(candidate, texts, SAMPLE_TIMEOUT_S, stop_at_timeout=True)
        agreed = 0
        differing = []
        for text, old, new in zip(texts, old_runs, new_runs):
            if old.timed_out:
                continue   # the original is too slow on this text for us to know its answer
            if not new.timed_out and _visible(old, same_groups) == _visible(new, same_groups):
                agreed += 1
            else:
                differing.append((text, old, new))
        if not differing:
            return agreed, 0, None, None
        # The shortest is the easiest for a reader to check by hand.
        text, old, new = min(differing, key=lambda case: len(case[0]))
        difference = (f"on the counterexample the original gives {_describe(old, same_groups)}, "
                      f"the rewrite gives {_describe(new, same_groups)}")
        return agreed, len(differing), text, difference

    def _old(self, texts: list[str]) -> list[MatchRun]:
        """The original's runs, made once per text and shared by all candidates;
        after ORIGINAL_TIMEOUTS_ALLOWED timeouts the rest stay unanswered."""
        missing = [text for text in texts if text not in self._old_runs]
        runs: list[MatchRun] = []
        timeouts = sum(run.timed_out for run in self._old_runs.values())
        while len(runs) < len(missing) and timeouts < ORIGINAL_TIMEOUTS_ALLOWED:
            batch = self._run(self.pattern, missing[len(runs):], SAMPLE_TIMEOUT_S,
                              stop_at_timeout=True)
            runs += batch
            timeouts += batch[-1].timed_out
        runs += [_UNANSWERED] * (len(missing) - len(runs))
        self._old_runs.update(zip(missing, runs))
        return [self._old_runs[text] for text in texts]

    def _run(self, pattern: str, texts: list[str], timeout_s: float,
             stop_at_timeout: bool = False) -> list[MatchRun]:
        """ChildMatcher.run under the deadline; OutOfTime if it was reached."""
        runs = self._child.run(pattern, self._flags, self._mode, texts, timeout_s,
                               stop_at_timeout=stop_at_timeout, deadline=self._deadline)
        self._check_time()
        return runs

    def _check_time(self) -> None:
        if time.monotonic() >= self._deadline:
            raise OutOfTime


def describe_residual(found: str, seconds: float, chars: int) -> str:
    """The residual in words, never contradicting its own measurement.

    The static label says how time could grow; the measurement says how it
    did on the rewrite. When the label's attack runs fast (under
    CLEARLY_SLOW_S at chars characters), the label is shown as static and
    the growth as not reproduced.
    """
    if seconds >= ATTACK_TIMEOUT_S:
        return (f"{found} (the rewrite still runs its attack for over {ATTACK_TIMEOUT_S:g} s "
                f"at {chars:,} chars)")
    measured = f"{seconds * 1000:.3g} ms at {chars:,} chars"
    if seconds < CLEARLY_SLOW_S:
        return f"static: {found}; its attack measured {measured} (not reproduced)"
    return f"{found} (the rewrite runs its attack in {measured})"


def _visible(run: MatchRun, with_groups: bool):
    """What a caller can observe: no match, the span, or every group's span too."""
    if run.regs is None:
        return None
    return run.regs if with_groups else run.regs[0]


def _describe(run: MatchRun, with_groups: bool) -> str:
    if run.timed_out:
        return f"no answer within {SAMPLE_TIMEOUT_S:g} s"
    if run.regs is None:
        return "no match"
    text = f"span {run.regs[0]}"
    if with_groups and len(run.regs) > 1:
        text += f", groups {list(run.regs[1:])}"
    return text
