"""Time CPython's re on attack strings, and grow an attack until it hangs.

Every hang the bench reports comes from this module, for every tool alike: a tool's own claim
is never counted, only a run measured here.
"""
from __future__ import annotations

import json
import subprocess
import sys
from dataclasses import dataclass

HANG_SECONDS = 1.0
CAP_CHARS = 100_000
KILL_SECONDS = 5.0

# The child compiles before starting the clock, because compiling is not the hang we are after.
# It runs in its own process because a backtracking re call holds the GIL inside C and cannot be
# interrupted from Python: killing the process is the only bound.
_TIMER = """
import json, re, sys, time
pattern, flags, mode, text = json.load(sys.stdin)
call = getattr(re.compile(pattern, flags), mode)
start = time.perf_counter()
call(text)
print(time.perf_counter() - start)
"""


class MeasureError(RuntimeError):
    """The child failed for a reason other than time (bad pattern, out of memory)."""


@dataclass(frozen=True)
class Attack:
    """prefix_1 + pump_1 * (n + bias_1) + ... + suffix: one shape for every tool's witness.

    hangproof and regexploit give one pump; recheck gives several, each with a bias added to n.
    """

    parts: tuple[tuple[str, str, int], ...]
    suffix: str

    @classmethod
    def single(cls, prefix: str, pump: str, suffix: str) -> Attack:
        return cls(((prefix, pump, 0),), suffix)

    def text(self, n: int) -> str:
        pumped = (prefix + pump * max(0, n + bias) for prefix, pump, bias in self.parts)
        return "".join(pumped) + self.suffix


@dataclass(frozen=True)
class Timing:
    seconds: float
    killed: bool


@dataclass(frozen=True)
class Witness:
    """The outcome of growing one attack: hangs is True only for a measured run."""

    length: int
    seconds: float
    hangs: bool
    killed: bool
    curve: tuple[tuple[int, float], ...]


def time_call(pattern: str, flags: int, mode: str, text: str,
              kill_seconds: float = KILL_SECONDS) -> Timing:
    """Seconds that re.compile(pattern, flags).<mode>(text) takes in a fresh interpreter."""
    payload = json.dumps([pattern, flags, mode, text])
    try:
        done = subprocess.run([sys.executable, "-I", "-c", _TIMER], input=payload,
                              capture_output=True, text=True, timeout=kill_seconds)
    except subprocess.TimeoutExpired:
        return Timing(kill_seconds, killed=True)
    if done.returncode != 0:
        last_line = (done.stderr.strip().splitlines() or ["no output"])[-1]
        raise MeasureError(last_line)
    return Timing(float(done.stdout), killed=False)


def pump_counts(attack: Attack, cap: int = CAP_CHARS):
    """1, 2, 4, ... pumps, then the largest count whose text still fits in cap characters.

    Doubling keeps the number of child processes logarithmic in the cap. An exponential pump
    overshoots by at most one doubling, and the kill timeout bounds what that costs.
    """
    base = len(attack.text(0))
    step = len(attack.text(1)) - base
    if base > cap:
        return
    if step <= 0:
        yield 1
        return
    largest = (cap - base) // step
    n = 1
    while n < largest:
        yield n
        n *= 2
    yield largest


def grow(pattern: str, flags: int, mode: str, attack: Attack, *,
         hang_seconds: float = HANG_SECONDS, cap: int = CAP_CHARS,
         kill_seconds: float = KILL_SECONDS) -> Witness:
    """Grow the attack until re takes hang_seconds, or until it would pass cap characters.

    A run over the budget is repeated and the faster of the two kept, so one slow scheduler tick
    on a shared machine cannot turn into a claimed hang. A killed run needs no repeat: it ran for
    kill_seconds of wall time, several times the budget.
    """
    curve: list[tuple[int, float]] = []
    for n in pump_counts(attack, cap):
        text = attack.text(n)
        first = time_call(pattern, flags, mode, text, kill_seconds)
        curve.append((len(text), round(first.seconds, 4)))
        if first.seconds < hang_seconds:
            continue
        if first.killed:
            return Witness(len(text), first.seconds, True, True, tuple(curve))
        second = time_call(pattern, flags, mode, text, kill_seconds)
        confirmed = min(first.seconds, second.seconds)
        if confirmed >= hang_seconds:
            return Witness(len(text), round(confirmed, 4), True, False, tuple(curve))
    length, seconds = curve[-1] if curve else (0, 0.0)
    return Witness(length, seconds, False, False, tuple(curve))


# A recorded witness (as bench/numbers.json stores it) can only flip between runs if it was timed
# at the last size the cap allows (any earlier size that fell short is simply grown again) and
# landed within a factor of two of the 1 s line: 1-2 s if it hung, 0.5-1 s if it did not.
BORDERLINE_FACTOR = 2.0


def is_borderline(witness: dict | None) -> bool:
    if not witness or not witness.get("curve"):
        return False
    slowest = max(seconds for _, seconds in witness["curve"])
    if witness["hangs"]:
        at_last_size = witness["length"] > CAP_CHARS // 2
        near_line = slowest < HANG_SECONDS * BORDERLINE_FACTOR
        return at_last_size and not witness["killed"] and near_line
    return slowest >= HANG_SECONDS / BORDERLINE_FACTOR
