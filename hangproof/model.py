"""Result types shared by every stage of the analysis.

They are frozen dataclasses so a Result can be hashed, compared in tests and
serialised to JSON without any stage mutating another stage's output.
"""
from __future__ import annotations

import enum
from dataclasses import dataclass, field


# The three calls whose matching an analysis is about: re.search, re.match and
# re.fullmatch. Every module that takes a mode checks it against this tuple.
MODES = ("search", "match", "fullmatch")

# Pump.kind. Plain strings, so that results serialise to the same JSON.
EXPONENTIAL = "exponential"
POLYNOMIAL = "polynomial"
# No pump grows with the input, but one input whose length the pattern's own
# size sets has too many parses: the attack is fixed (prefix + suffix, empty
# pump), and the work grows with the pattern, not with the input.
FINITE = "finite"


# Result.severity of a proven hang, from the length of input the proof needed:
# a hang on a short input is reachable through nearly any input field, one
# that needs tens of thousands of characters only where long inputs get in.
SEVERE = "severe"
NEEDS_LONG_INPUT = "needs-long-input"
SEVERE_INPUT_CHARS = 1_000


class Verdict(str, enum.Enum):
    SAFE = "safe"
    CAN_HANG = "can-hang"            # static finding; no measured proof (yet)
    HANGS_PROVEN = "hangs-proven"    # a measured run in CPython's re passed the time budget
    UNSUPPORTED = "unsupported"      # a construct we cannot analyse soundly (named in Result.unsupported)
    INVALID = "invalid"              # not a valid Python regular expression


@dataclass(frozen=True)
class Reading:
    """One way the pattern reads a pump string: for each of its characters,
    where in Why.pattern the position that reads it is (start, end), and,
    when the character starts a new round of a loop, where that loop is."""
    spans: tuple[tuple[int, int] | None, ...]
    restarts: tuple[tuple[int, int] | None, ...]


@dataclass(frozen=True)
class Why:
    """Why a pump hangs, as the automaton shows it: distinct readings of the
    pump string (two for an exponential pump, one per loop of a polynomial
    chain), with spans into the pattern as Python's parser reads it."""
    pattern: str                        # the regex as re._parser reads it; spans index into it
    pump: str
    loops: tuple[tuple[int, int], ...]  # where the loops the pump lives in are
    readings: tuple[Reading, ...]
    text: str                           # one line for a person
    # True when pattern is CPython's reading of the regex rather than the text
    # as written ((a|a)* reads as (a(?:|))*, flags given apart are not in it)
    as_parsed: bool = False


@dataclass(frozen=True)
class Pump:
    kind: str                 # EXPONENTIAL, POLYNOMIAL or FINITE
    degree: int | None        # polynomial degree k (time ~ n^k); None for exponential
    prefix: str
    pump: str
    suffix: str
    where: str                # human-readable location in the pattern
    # The repeat count after which the pump stops growing, when its loop is a
    # counted repeat x{m,n} the analysis treated as unbounded (n too large to
    # unroll): the blow-up is then fixed, at most what n repeats give.
    bound: int | None = None
    # Why it hangs, when the analysis could show it (see why.py); None for a
    # fixed (finite) attack and for pumps the measured sweep found.
    why: Why | None = field(default=None, compare=False)

    def attack(self, n: int) -> str:
        return self.prefix + self.pump * n + self.suffix


@dataclass(frozen=True)
class Proof:
    call: str                                  # e.g. "re.search"
    curve: tuple[tuple[int, float], ...]       # (input length in chars, seconds)
    proven: bool
    growth: str                                # e.g. "x2.0 per +2 chars" or "~n^3.8"
    # True when the proving run was killed at the per-run time limit, so its
    # time is a lower bound and must be reported as "over N s".
    stopped: bool = False
    # CPU seconds the proof spent (its re calls and its own bookkeeping), so
    # that callers can share one allowance between several proofs.
    spent_s: float = field(default=0.0, compare=False)


@dataclass(frozen=True)
class FixStep:
    """One change a rewrite made: the rule, the part of the pattern it changed,
    what that part became, and why the change keeps meaning (or, for the
    atomic group, that it rests on the differential test alone)."""
    rule: str
    before: str
    after: str
    reason: str = ""
    # True when the rule's proof shows meaning is kept; False when only the
    # differential test vouches for it ("tested, not proven").
    exact: bool = True


@dataclass(frozen=True)
class Fix:
    pattern: str
    how: str
    attack_seconds_after: float
    agreed: int
    disagreed: int
    # The shortest generated string on which the rewrite and the original differ,
    # when they do; None for a verified fix.
    counterexample: str | None = None
    # What a fresh analysis of the rewrite still finds: "safe", or the remaining
    # worst case (e.g. "polynomial, degree 2"). A fix that only defuses the one
    # attack we measured must not read as "linear".
    residual: str = ""
    # The call shapes the rewrite gave the same result for on every decided test
    # string: re.search / match / fullmatch, "finditer" (all non-overlapping
    # matches, as findall, sub and split see them) and "search_from" (search
    # starting at later positions). A rewrite is a drop-in only for these.
    verified_for: tuple[str, ...] = ()
    # The changes, in order; how is their text plus the verifier's remarks.
    steps: tuple[FixStep, ...] = ()
    # Why the agreement is too little evidence (too few decided strings, or an
    # original that could not answer); the counts above stay the real ones.
    shortfall: str | None = None
    # What vouches for the rewrite, in the one wording every surface shows:
    # "every step proven by a rule; same results on N test strings" or
    # "tested on N strings, not proven by a rule" (fix/verify.py).
    evidence: str = ""
    # The oldest Python whose re compiles the rewrite, when it is newer than
    # what the original needs: "3.11" for possessive quantifiers and atomic
    # groups; "" when the rewrite adds no such syntax.
    needs_python: str = ""

    @property
    def verified(self) -> bool:
        return self.disagreed == 0 and self.agreed > 0 and self.shortfall is None


@dataclass(frozen=True)
class Notation:
    """Another reading of a pasted pattern (source notation such as /.../i or
    doubled backslashes), reported beside the verdict, never instead of it."""
    meant: str
    flags: int
    meant_verdict: Verdict       # by static analysis alone
    command: str                 # the command line that checks it


@dataclass(frozen=True)
class Result:
    pattern: str
    flags: int
    mode: str
    verdict: Verdict
    pumps: tuple[Pump, ...] = ()
    proof: Proof | None = None
    fix: Fix | None = None
    unsupported: tuple[str, ...] = ()
    notes: tuple[str, ...] = field(default_factory=tuple)
    # When the pattern looks pasted with its source notation: the other reading.
    notation: Notation | None = None

    @property
    def attack_length(self) -> int | None:
        """Characters of the input the proof rests on; None unless proven."""
        if self.verdict is not Verdict.HANGS_PROVEN or not self.proof or not self.proof.curve:
            return None
        return self.proof.curve[-1][0]

    @property
    def severity(self) -> str | None:
        """SEVERE when the proof needed at most SEVERE_INPUT_CHARS characters,
        NEEDS_LONG_INPUT when it needed more; None unless proven."""
        length = self.attack_length
        if length is None:
            return None
        return SEVERE if length <= SEVERE_INPUT_CHARS else NEEDS_LONG_INPUT
