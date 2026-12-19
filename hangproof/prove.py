"""Prove a hang: time CPython's own re on a growing attack string.

A static finding says a pattern *can* backtrack badly; this module turns it
into a measurement. Each timing runs the real re call in a separate Python
process, because a runaway match spins inside C code holding the GIL and
cannot be interrupted from the process that started it: the only reliable
way to stop it is to kill the process.
"""
from __future__ import annotations

import json
import math
import os
import re
import select
import subprocess
import sys
import time
from dataclasses import dataclass

from .model import Proof, Pump

MODES = ("search", "match", "fullmatch")
KINDS = ("exponential", "polynomial")

# Runs faster than this are dominated by timer resolution and interpreter
# noise, so they say nothing about how the time grows.
NOISE_FLOOR_S = 1e-3
# Growth is fitted on the slowest few runs: lower-order terms still dominate
# the small ones, and we want the asymptotic rate.
FIT_POINTS = 4
# Real exponential hangs pass a one-second budget within 20-40 pumps.
EXPONENTIAL_SINGLE_STEPS = 64

# The child reads one JSON request per line, [pattern, flags, method, texts],
# and answers one line per text as soon as that text is done, so the parent
# always knows which text a stuck child is working on. The clock is read in
# the child around the re call alone: process start-up, compilation and the
# pipe never count towards a measured time.
_CHILD_SOURCE = """\
import json, re, sys, time
compiled = {}
for line in sys.stdin:
    pattern, flags, method, texts = json.loads(line)
    if (pattern, flags) not in compiled:
        compiled[pattern, flags] = re.compile(pattern, flags)
    call = getattr(compiled[pattern, flags], method)
    for text in texts:
        start = time.perf_counter()
        found = call(text)
        seconds = time.perf_counter() - start
        print(json.dumps([seconds, found.regs if found else None]), flush=True)
"""


@dataclass(frozen=True)
class MatchRun:
    """The outcome of one re call made in the child process."""

    seconds: float   # perf_counter time of the call; the time limit when it was killed
    regs: tuple | None   # Match.regs: the span, then each group's span; None for no match
    timed_out: bool = False


class ChildMatcher:
    """A Python process that makes re calls for us and can be killed mid-match.

    One process serves many calls, since starting one costs tens of
    milliseconds and a fast match microseconds; it is replaced only after a
    kill. Waiting uses select() on a pipe, which works on Linux and macOS
    (not on Windows).
    """

    def __init__(self) -> None:
        self._process: subprocess.Popen | None = None
        self._pending = bytearray()

    def __enter__(self) -> ChildMatcher:
        return self

    def __exit__(self, *exc_info) -> None:
        self.close()

    def close(self) -> None:
        """Kill the child, if there is one; the next call starts a new one."""
        if self._process is None:
            return
        self._process.kill()
        self._process.wait()
        self._process.stdin.close()
        self._process.stdout.close()
        self._process = None
        self._pending.clear()

    def time(self, pattern: str, flags: int, method: str, text: str, timeout_s: float) -> MatchRun:
        """One call of re.<method>(pattern, text); see run()."""
        return self.run(pattern, flags, method, [text], timeout_s)[0]

    def run(self, pattern: str, flags: int, method: str, texts: list[str],
            timeout_s: float) -> list[MatchRun]:
        """re.<method>(pattern, text, flags) for each text, in order.

        A call still running after timeout_s is killed with its process and
        recorded as timed out; the texts after it go to a fresh process.
        Its recorded time, timeout_s, is a lower bound, measured by the
        parent from the moment it started waiting for that answer.
        """
        if method not in MODES:
            raise ValueError(f"method must be one of {', '.join(MODES)}, not {method!r}")
        runs: list[MatchRun] = []
        while len(runs) < len(texts):
            remaining = texts[len(runs):]
            self._send([pattern, flags, method, remaining])
            for _ in remaining:
                line = self._read_line(timeout_s)
                if line is None:
                    self.close()
                    runs.append(MatchRun(timeout_s, None, timed_out=True))
                    break
                runs.append(_parse_answer(line))
        return runs

    def _send(self, request: list) -> None:
        if self._process is None:
            self._process = subprocess.Popen(
                # -I: ignore PYTHON* variables, user site-packages and the
                # current directory, so a stray re.py cannot replace the real one.
                [sys.executable, "-I", "-W", "ignore", "-c", _CHILD_SOURCE],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        self._process.stdin.write(json.dumps(request).encode("ascii") + b"\n")
        self._process.stdin.flush()

    def _read_line(self, timeout_s: float) -> bytes | None:
        """The next answer line, or None if none arrived within timeout_s.

        Reads raw chunks into our own buffer: a buffered reader could hold
        several answers already, while select() would report the pipe empty
        and make us kill a child that had in fact finished.
        """
        deadline = time.monotonic() + timeout_s
        stdout = self._process.stdout.fileno()
        while b"\n" not in self._pending:
            left = deadline - time.monotonic()
            if left <= 0 or not select.select([stdout], [], [], left)[0]:
                return None
            chunk = os.read(stdout, 1 << 16)
            if not chunk:
                code = self._process.wait()
                self.close()
                raise ChildProcessError(f"the matcher process exited with code {code} mid-request")
            self._pending += chunk
        end = self._pending.index(b"\n")
        line = bytes(self._pending[:end])
        del self._pending[:end + 1]
        return line


def _parse_answer(line: bytes) -> MatchRun:
    seconds, regs = json.loads(line)
    spans = None if regs is None else tuple(tuple(span) for span in regs)
    return MatchRun(seconds, spans)


def prove(pattern: str, flags: int, mode: str, pump: Pump, budget_s: float = 1.0,
          cap_chars: int = 100_000, per_try_timeout_s: float = 10.0) -> Proof:
    """Grow pump.attack(n) until one run of re.<mode> takes longer than budget_s.

    Proof.proven is True only when a measured run passed the budget; that run
    is the last point of the curve. Otherwise n grows until the attack would
    exceed cap_chars, and the last run is made at the largest n that fits, so
    "not proven" always means "measured up to the cap". A run still going
    after per_try_timeout_s is killed and enters the curve at that time.
    """
    _check_arguments(mode, pump, budget_s, cap_chars, per_try_timeout_s)
    re.compile(pattern, flags)  # raise re.error here, not as a dead child process
    frame = len(pump.prefix) + len(pump.suffix)
    largest_n = (cap_chars - frame) // len(pump.pump)
    curve: list[tuple[int, float]] = []
    killed_at = None
    with ChildMatcher() as child:
        for n in pump_counts(pump.kind, largest_n):
            text = pump.attack(n)
            run = child.time(pattern, flags, mode, text, per_try_timeout_s)
            curve.append((len(text), run.seconds))
            if run.timed_out:
                killed_at = run.seconds
            if run.seconds > budget_s:
                break
    proven = bool(curve) and curve[-1][1] > budget_s
    # A killed run's time is only a lower bound: fitting it would flatten the curve.
    measured = curve[:-1] if killed_at is not None else curve
    growth = describe_growth(pump.kind, measured, len(pump.pump), killed_at)
    return Proof(call=f"re.{mode}", curve=tuple(curve), proven=proven, growth=growth)


def _check_arguments(mode: str, pump: Pump, budget_s: float, cap_chars: int,
                     per_try_timeout_s: float) -> None:
    if mode not in MODES:
        raise ValueError(f"mode must be one of {', '.join(MODES)}, not {mode!r}")
    if pump.kind not in KINDS:
        raise ValueError(f"pump kind must be one of {', '.join(KINDS)}, not {pump.kind!r}")
    if not pump.pump:
        raise ValueError("the pump string is empty, so the attack cannot grow")
    if not (math.isfinite(budget_s) and budget_s > 0):
        raise ValueError("budget_s must be a positive number of seconds")
    if cap_chars < 1:
        raise ValueError("cap_chars must be at least 1")
    # A run killed before the budget would prove nothing, however long it ran.
    if not (math.isfinite(per_try_timeout_s) and per_try_timeout_s > budget_s):
        raise ValueError("per_try_timeout_s must be longer than budget_s")


def pump_counts(kind: str, largest_n: int):
    """The pump counts to try, ending exactly at largest_n (if it is positive).

    Exponential time multiplies by a constant base per pump, so n grows one
    pump at a time: the run that passes the budget overshoots it by at most
    one factor of the base, which keeps the proof short. Past
    EXPONENTIAL_SINGLE_STEPS pumps the step widens to an eighth of n, so a
    base close to 1 does not need thousands of runs. Polynomial time needs
    the length to double between runs to show its degree, and doubling
    reaches a 100,000-character cap in 17 runs.
    """
    n = 1
    while n < largest_n:
        yield n
        n = _next_count(kind, n)
    if largest_n >= 1:
        yield largest_n


def _next_count(kind: str, n: int) -> int:
    if kind == "polynomial":
        return n * 2
    if n < EXPONENTIAL_SINGLE_STEPS:
        return n + 1
    return n + n // 8


def describe_growth(kind: str, curve, pump_chars: int, killed_at: float | None = None) -> str:
    """Fit the slowest runs of the curve: "x2.0 per +1 chars" or "~n^2.0".

    Exponential: the factor the time grows by per added pump. Polynomial: the
    slope of log(time) over log(length), i.e. k in time ~ n^k.
    """
    slow = [(chars, seconds) for chars, seconds in curve if seconds >= NOISE_FLOOR_S]
    points = slow[-FIT_POINTS:]
    if len({chars for chars, _ in points}) < 2:
        text = f"too fast to fit (fewer than 2 runs over {NOISE_FLOOR_S * 1000:g} ms)"
    elif kind == "exponential":
        text = f"x{exponential_ratio(points, pump_chars):.1f} per +{pump_chars} chars"
    else:
        text = f"~n^{polynomial_degree(points):.1f}"
    if killed_at is not None:
        text += f" (last run killed at the {killed_at:g} s limit)"
    return text


def exponential_ratio(points, pump_chars: int) -> float:
    """Least-squares growth factor of the time per pump_chars added characters."""
    slope = _slope([chars for chars, _ in points], [math.log(s) for _, s in points])
    return math.exp(slope * pump_chars)


def polynomial_degree(points) -> float:
    """Least-squares slope of log(time) against log(length)."""
    return _slope([math.log(chars) for chars, _ in points], [math.log(s) for _, s in points])


def _slope(xs: list[float], ys: list[float]) -> float:
    mean_x = sum(xs) / len(xs)
    mean_y = sum(ys) / len(ys)
    covariance = sum((x - mean_x) * (y - mean_y) for x, y in zip(xs, ys))
    variance = sum((x - mean_x) ** 2 for x in xs)
    return covariance / variance
