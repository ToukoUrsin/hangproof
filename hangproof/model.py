"""Result types shared by every stage of the analysis.

They are frozen dataclasses so a Result can be hashed, compared in tests and
serialised to JSON without any stage mutating another stage's output.
"""
from __future__ import annotations

import enum
from dataclasses import dataclass, field


class Verdict(str, enum.Enum):
    SAFE = "safe"
    CAN_HANG = "can-hang"            # static finding; no measured proof (yet)
    HANGS_PROVEN = "hangs-proven"    # a measured run in CPython's re passed the time budget
    UNSUPPORTED = "unsupported"      # a construct we cannot analyse soundly (named in Result.unsupported)
    INVALID = "invalid"              # not a valid Python regular expression


@dataclass(frozen=True)
class Pump:
    kind: str                 # "exponential" or "polynomial"
    degree: int | None        # polynomial degree k (time ~ n^k); None for exponential
    prefix: str
    pump: str
    suffix: str
    where: str                # human-readable location in the pattern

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

    @property
    def verified(self) -> bool:
        return self.disagreed == 0 and self.agreed > 0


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
