r"""Prove a hang: time CPython's own re on a growing attack string.
See docs/DESIGN.md, "prove.py: measuring the hang".

A static finding says a pattern *can* backtrack badly; this module turns it
into a measurement. Each timing runs the real re call in a separate Python
process, because a runaway match spins inside C code holding the GIL and
cannot be interrupted from the process that started it: the only reliable
way to stop it is to kill the process.

Algorithm, in plain words: time pump.attack(n) for growing n (one pump at a
time for an exponential pump, then an eighth of n; doubling for a polynomial
one) until a run takes longer than the budget, up to CAP_CHARS characters.
A run far past the budget is bisected down to one between the budget and
OVERSHOOT_FACTOR times it, so the headline is a measured time, not a lower
bound. A fixed (FINITE) attack is timed as it is. Every time is the CPU time
of the re call in the child (a kernel CPU timer stops it at its limit), so a
busy machine neither inflates a time nor changes a verdict; CpuAllowance
counts the CPU a whole proof may spend. The growth is a least-squares fit:
log(time) against length for an exponential pump (a factor per pump),
log(time) against log(length) for a polynomial one (the degree), on runs of
at least FIT_FLOOR_S, with runs added between lengths when there are too few.

The definition of a hang (a measured run past the budget, by default 1 s on
at most 100,000 characters) is the README's; there is no outside reference
for the procedure.
"""
from __future__ import annotations

import json
import math
import queue
import re
import signal
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, replace

from .budget import WALL_BACKSTOP_FACTOR
from .model import EXPONENTIAL, FINITE, MODES, POLYNOMIAL, Proof, Pump

# What the child can run: one call in a mode, every non-overlapping match
# (what findall, finditer, sub and split see), or a call in a mode from later
# positions (pattern.search(s, pos), match and fullmatch alike, where
# lookbehinds see before pos).
CALLS = MODES + ("finditer", "search_from", "match_from", "fullmatch_from")
KINDS = (EXPONENTIAL, POLYNOMIAL, FINITE)
FIXED_INPUT = "fixed input: the work grows with the pattern, not the input"
# A fixed attack is timed this many times and its fastest run counts, so a
# machine hiccup cannot pass the budget for it.
FIXED_REPEATS = 3

# Runs faster than this are dominated by timer resolution and interpreter
# noise, so they say nothing about how the time grows.
NOISE_FLOOR_S = 1e-3
# Growth is fitted on the slowest few runs: lower-order terms still dominate
# the small ones, and we want the asymptotic rate.
FIT_POINTS = 4
# An exponential pump's growth is the median step ratio of this many runs.
EXPONENTIAL_FIT_POINTS = 8
# A proof's growth is fitted on runs of at least this much CPU when it has
# FIT_MIN_POINTS of them: on a fast CPU the bar is passed at a short length,
# and runs of a few milliseconds, where per-call costs and timer resolution
# weigh, made a quadratic read ~n^2.6. Up to MAX_FIT_RUNS extra runs between
# measured lengths are made to get there (see _fill_for_fit).
FIT_FLOOR_S = 0.02
FIT_MIN_POINTS = 3
MAX_FIT_RUNS = 3
# A proof run should take between the budget and this many times it: far
# enough over to be unambiguous, close enough that the headline is honest.
OVERSHOOT_FACTOR = 4.0
# How long close() waits for the reader thread after the kill closed its pipe.
READER_JOIN_S = 1.0
# The whole proof, every run included, ends within this many seconds of CPU
# (see CpuAllowance); past it the proof reports what it measured so far.
PROOF_DEADLINE_S = 60.0
# The longest input a proof tries: the README's hang is a slow run on at most this many characters.
CAP_CHARS = 100_000
# Real exponential hangs pass a one-second budget within 20-40 pumps.
EXPONENTIAL_SINGLE_STEPS = 64

# The child reads one JSON request per line, [pattern, flags, method, texts],
# and answers one line per text as soon as that text is done, so the parent
# always knows which text a stuck child is working on. The clock is read in
# the child around the re call alone: process start-up, compilation and the
# pipe never count towards a measured time.
_CHILD_SOURCE = """\
import json, re, signal, sys, time
# A CPU-time limit per call: when it passes, the kernel ends this process with
# SIGPROF (no handler is installed, and a match running in C could not run one).
CPU_TIMER = getattr(signal, "setitimer", None)
def regs(found):
    return found.regs if found else None
def answer(regex, method, text):
    if method == "finditer":
        return [found.regs for found in regex.finditer(text)]
    if method.endswith("_from"):   # search_from, match_from, fullmatch_from
        positions = [pos for pos in (1, 2, len(text) // 2) if 0 < pos <= len(text)]
        call = getattr(regex, method[:-len("_from")])
        return [regs(call(text, pos)) for pos in positions]
    return regs(getattr(regex, method)(text))
compiled = {}
for line in sys.stdin:
    pattern, flags, method, texts, cpu_limit = json.loads(line)
    if (pattern, flags) not in compiled:
        compiled[pattern, flags] = re.compile(pattern, flags)
    regex = compiled[pattern, flags]
    for text in texts:
        start, cpu_start = time.perf_counter(), time.process_time()
        if cpu_limit and CPU_TIMER:
            CPU_TIMER(signal.ITIMER_PROF, cpu_limit)
        try:
            result, error = answer(regex, method, text), None
        except Exception as exc:  # re itself can fail on a valid pattern (a CPython bug)
            result, error = None, f"re raised {type(exc).__name__}: {exc}"
        if cpu_limit and CPU_TIMER:
            CPU_TIMER(signal.ITIMER_PROF, 0)
        seconds = time.perf_counter() - start
        cpu = time.process_time() - cpu_start
        print(json.dumps([seconds, cpu, result, error]), flush=True)
"""


@dataclass(frozen=True)
class MatchRun:
    """The outcome of one re call made in the child process."""

    seconds: float   # perf_counter time of the call; the time limit when it was killed
    # Match.regs (the span, then each group's span) or None for no match; for
    # "finditer" a tuple of those, for "search_from" one per start position.
    regs: tuple | None
    timed_out: bool = False
    # The child process died (out of memory, killed from outside) before it
    # answered: the call has no answer and no time, not even a lower bound.
    crashed: bool = False
    # CPU time of the call in the child: unlike seconds (wall time) it does
    # not grow when other programs share the machine.
    cpu_seconds: float | None = None
    # re itself raised instead of answering (CPython 3.12.3 raises SystemError
    # on some valid patterns): no answer, and its time measures nothing.
    error: str | None = None

    @property
    def answered(self) -> bool:
        """Whether the call gave an answer: it finished, in time, without an error."""
        return not (self.timed_out or self.crashed or self.error)

    @property
    def cost(self) -> float:
        """What the call cost the matcher: its CPU time when measured, else its wall time."""
        return self.seconds if self.cpu_seconds is None else self.cpu_seconds


class ChildMatcher:
    """A Python process that makes re calls for us and can be killed mid-match.

    One process serves many calls, since starting one costs tens of
    milliseconds and a fast match microseconds; it is replaced only after a
    kill. Answers are read by a thread that copies each line into a queue,
    and the parent waits on the queue with a timeout: unlike select() on a
    pipe, this works the same on Linux, macOS and Windows.
    """

    def __init__(self) -> None:
        self._process: subprocess.Popen | None = None
        self._answers: queue.Queue | None = None
        self._reader: threading.Thread | None = None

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
        # The kill closes the pipe, so the reader sees the end of output and stops.
        self._reader.join(READER_JOIN_S)
        self._process.stdin.close()
        self._process.stdout.close()
        self._process = self._answers = self._reader = None

    def time(self, pattern: str, flags: int, method: str, text: str, timeout_s: float) -> MatchRun:
        """One call of re.<method>(pattern, text); see run()."""
        return self.run(pattern, flags, method, [text], timeout_s)[0]

    def run(self, pattern: str, flags: int, method: str, texts: list[str], timeout_s: float,
            stop_at_timeout: bool = False, deadline: float | None = None,
            cpu_limit_s: float | None = None) -> list[MatchRun]:
        """re.<method>(pattern, text, flags) for each text, in order.

        A call still running after timeout_s is killed with its process and
        recorded as timed out; the texts after it go to a fresh process, or,
        with stop_at_timeout, are not run at all (the list is then shorter).
        A timed-out call's recorded time is a lower bound, measured by the
        parent from the moment it started waiting. deadline (a
        time.monotonic() value) bounds the whole batch: no wait runs past
        it, and once it has passed the remaining texts are not run.

        cpu_limit_s, when given, is a limit on each call's CPU time, which
        unlike wall time does not stretch when other programs load the
        machine: a call over it is timed out at exactly that cost, so the
        same strings time out on a quiet and a busy machine. On POSIX the
        child's kernel enforces it (SIGPROF); elsewhere a finished call over
        it is marked timed out, and timeout_s alone stops a runaway.
        """
        if method not in CALLS:
            raise ValueError(f"method must be one of {', '.join(CALLS)}, not {method!r}")
        runs: list[MatchRun] = []
        while len(runs) < len(texts):
            remaining = texts[len(runs):]
            self._send([pattern, flags, method, remaining, cpu_limit_s])
            for _ in remaining:
                wait = _wait_until(timeout_s, deadline)
                line = self._read_line(wait) if wait > 0 else None
                if line is _DIED:
                    runs.append(self._death(cpu_limit_s))
                    break
                if line is None:
                    self.close()
                    if wait > 0:
                        runs.append(MatchRun(wait, None, timed_out=True))
                    break
                runs.append(_within(_parse_answer(line), cpu_limit_s))
            out_of_time = deadline is not None and time.monotonic() >= deadline
            if out_of_time or (stop_at_timeout and runs and runs[-1].timed_out):
                break
        return runs

    def _death(self, cpu_limit_s: float | None) -> MatchRun:
        """The run whose answer never came because the child ended: its CPU
        limit (SIGPROF), which is a time-out at that cost, or a crash."""
        code = self._process.wait()
        self.close()
        if cpu_limit_s and code == -_CPU_LIMIT_SIGNAL:
            return MatchRun(cpu_limit_s, None, timed_out=True, cpu_seconds=cpu_limit_s)
        return MatchRun(0.0, None, timed_out=True, crashed=True)

    def _send(self, request: list) -> None:
        """Hand the request to the child, starting a fresh one if it is gone."""
        data = json.dumps(request).encode("ascii") + b"\n"
        if self._process is not None:
            try:
                self._process.stdin.write(data)
                self._process.stdin.flush()
                return
            except OSError:    # it died between requests: start another
                self.close()
        self._start()
        self._process.stdin.write(data)
        self._process.stdin.flush()

    def _start(self) -> None:
        self._process = subprocess.Popen(
            # -I: ignore PYTHON* variables, user site-packages and the
            # current directory, so a stray re.py cannot replace the real one.
            [sys.executable, "-I", "-W", "ignore", "-c", _CHILD_SOURCE],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        self._answers = queue.Queue()
        self._reader = threading.Thread(target=_copy_lines, daemon=True,
                                        args=(self._process.stdout, self._answers))
        self._reader.start()

    def _read_line(self, timeout_s: float):
        """The next answer line; None if none arrived within timeout_s; _DIED
        if the child's output ended, which means it died mid-request."""
        try:
            line = self._answers.get(timeout=max(timeout_s, 0.0))
        except queue.Empty:
            return None
        return _DIED if line is None else line


# What _read_line returns when the child's output ended before its answer.
_DIED = object()
# The signal the child's CPU timer ends it with; None where there is none (Windows).
_CPU_LIMIT_SIGNAL = getattr(signal, "SIGPROF", None)


def _within(run: MatchRun, cpu_limit_s: float | None) -> MatchRun:
    """run, marked timed out at the limit if it finished but used more CPU
    time than cpu_limit_s (where no kernel timer stopped it first)."""
    if cpu_limit_s is None or run.cpu_seconds is None or run.cpu_seconds <= cpu_limit_s:
        return run
    return MatchRun(cpu_limit_s, None, timed_out=True, cpu_seconds=cpu_limit_s)


def _wait_until(timeout_s: float, deadline: float | None) -> float:
    """How long to wait for one answer: timeout_s, cut to what is left before deadline."""
    if deadline is None:
        return timeout_s
    return min(timeout_s, deadline - time.monotonic())


def _copy_lines(stream, answers: queue.Queue) -> None:
    """Copy the child's answer lines into the queue, then None at the end of its output."""
    for line in iter(stream.readline, b""):
        answers.put(line.rstrip(b"\r\n"))
    answers.put(None)


def _parse_answer(line: bytes) -> MatchRun:
    seconds, cpu_seconds, answer, error = json.loads(line)
    return MatchRun(seconds, _frozen(answer), cpu_seconds=cpu_seconds, error=error)


def _frozen(value):
    """JSON lists as tuples, all the way down, so answers can be compared and hashed."""
    if isinstance(value, list):
        return tuple(_frozen(item) for item in value)
    return value


class CpuAllowance:
    """A time allowance counted in CPU seconds, so that it lasts as long on a
    busy machine as on a quiet one: the CPU the child's re calls cost (their
    MatchRun.cost, added with spend) plus this process's own CPU since the
    allowance began. The wall clock only backs it up, WALL_BACKSTOP_FACTOR
    times longer, so that a starved machine still ends.

    Every decision about a hang (a proof run past the budget, the growth
    fit, the sweep's screening) rests on CPU time for the same reason: on a
    shared machine at load 10 a run of 0.6 s of CPU took over 1 s of wall
    time, and wall-clock curves gave a quadratic for a linear pattern."""

    def __init__(self, seconds: float):
        self.seconds = seconds
        self._child_s = 0.0
        self._cpu_start = time.process_time()
        self.wall_end = time.monotonic() + WALL_BACKSTOP_FACTOR * seconds
        self.reached = False

    def spend(self, runs) -> None:
        self._child_s += sum(run.cost for run in runs)

    def spent(self) -> float:
        return self._child_s + time.process_time() - self._cpu_start

    def left(self) -> float:
        """CPU seconds left; 0 (and reached) once the allowance or its wall backstop is used up."""
        left = self.seconds - self.spent()
        if left <= 0 or time.monotonic() >= self.wall_end:
            self.reached = True
            return 0.0
        return left

    def in_time(self) -> bool:
        return self.left() > 0


def _timed(child: ChildMatcher, pattern: str, flags: int, mode: str, text: str,
           cpu_limit_s: float, allowance: CpuAllowance) -> MatchRun:
    """One call limited to cpu_limit_s of CPU, its wall time backed up
    WALL_BACKSTOP_FACTOR times longer (and never past the allowance's
    backstop); its cost is charged to the allowance."""
    wall = min(WALL_BACKSTOP_FACTOR * cpu_limit_s, allowance.wall_end - time.monotonic())
    run = child.run(pattern, flags, mode, [text], max(wall, 0.0), cpu_limit_s=cpu_limit_s)[0]
    allowance.spend([run])
    return run


def _starved(run: MatchRun) -> bool:
    """Killed by the wall-clock backstop, not its CPU limit: how much CPU it
    had used is unknown, so the run measures nothing."""
    return run.timed_out and not run.crashed and run.cpu_seconds is None


STARVED = "was stopped by the wall-clock backstop before its CPU limit (the machine was too busy)"


def prove(pattern: str, flags: int, mode: str, pump: Pump, budget_s: float = 1.0,
          cap_chars: int = CAP_CHARS, per_try_timeout_s: float = 10.0,
          deadline_s: float = PROOF_DEADLINE_S) -> Proof:
    """Grow pump.attack(n) until one run of re.<mode> takes longer than budget_s
    of CPU time (see CpuAllowance for why CPU, not wall time).

    Proof.proven is True only when a run passed the budget; that run is the
    last point of the curve. When growth jumps far past the budget (or into
    the per-try kill), whole pump counts in between are bisected until a run
    completes between budget_s and OVERSHOOT_FACTOR times it, so the proof is
    a measured time, not a lower bound. Only if no such run can be found does
    the proof rest on a killed run, and then the growth text says so. If no
    run passes the budget, n grows until the attack would exceed cap_chars
    and the last run is made at the largest n that fits, so "not proven"
    always means "measured up to the cap" -- unless the whole proof reached
    deadline_s first, which the growth text then says.
    """
    _check_arguments(mode, pump, budget_s, cap_chars, per_try_timeout_s)
    if not (math.isfinite(deadline_s) and deadline_s > 0):
        raise ValueError("deadline_s must be a positive number of seconds")
    re.compile(pattern, flags)  # raise re.error here, not as a dead child process
    if pump.kind == FINITE:
        return _prove_fixed(pattern, flags, mode, pump, budget_s, per_try_timeout_s, deadline_s)
    largest_n = (cap_chars - len(pump.prefix) - len(pump.suffix)) // len(pump.pump)
    allowance = CpuAllowance(deadline_s)
    with ChildMatcher() as child:
        def time_at(n: int, timeout_s: float) -> Run | None:
            """The run at n pumps, cut short at the allowance; None once it is used up."""
            left = allowance.left()
            if left <= 0:
                return None
            allowed = min(timeout_s, left)
            text = pump.attack(n)
            run = _timed(child, pattern, flags, mode, text, allowed, allowance)
            if run.crashed or run.error or _starved(run):
                why = run.error or (STARVED if _starved(run) else "the timing process died")
                return Run(n, len(text), 0.0, unmeasured=why)
            if run.timed_out and allowed < timeout_s:
                allowance.reached = True   # the allowance, not the run's own limit, stopped it
            return Run(n, len(text), run.cost, run.timed_out)

        runs = _grow(time_at, pump.kind, largest_n, budget_s, per_try_timeout_s)
        runs += _bisect(time_at, runs, budget_s, per_try_timeout_s)
        runs += _fill_for_fit(time_at, runs, budget_s, per_try_timeout_s)
    proof = replace(_proof(mode, pump, runs, budget_s), spent_s=allowance.spent())
    if allowance.reached:
        proof = replace(proof, growth=f"{proof.growth}; the proof stopped at its "
                                      f"{deadline_s:g} s total limit")
    return proof


def _prove_fixed(pattern: str, flags: int, mode: str, pump: Pump, budget_s: float,
                 timeout_s: float, deadline_s: float) -> Proof:
    """A finite pump's proof: its one fixed attack, timed rather than grown.

    Nothing grows with the input, so there is no curve to fit; the proof is
    the fastest of FIXED_REPEATS runs. A run under the budget settles it (the
    fastest can only be faster), and a killed run is not repeated: it already
    says "at least the limit".
    """
    text = pump.attack(0)
    allowance = CpuAllowance(deadline_s)
    best = None
    with ChildMatcher() as child:
        for _ in range(FIXED_REPEATS):
            left = allowance.left()
            if left <= 0:
                break
            run = _timed(child, pattern, flags, mode, text, min(timeout_s, left), allowance)
            if run.crashed or run.error or _starved(run):
                break
            if best is None or run.cost < best.cost:
                best = run
            if run.timed_out or run.cost <= budget_s:
                break
    if best is None:
        return Proof(f"re.{mode}", (), False, f"{FIXED_INPUT}; the attack was not measured",
                     spent_s=allowance.spent())
    growth = FIXED_INPUT
    if best.timed_out:
        growth += f" (proof run stopped at the {best.cost:g} s limit: its time is a lower bound)"
    return Proof(f"re.{mode}", ((len(text), best.cost),), best.cost > budget_s, growth,
                 stopped=best.timed_out, spent_s=allowance.spent())


@dataclass(frozen=True)
class Run:
    """One timed attack: n pumps, its length, its CPU time, and whether it was killed."""

    n: int
    chars: int
    seconds: float
    killed: bool = False
    # Why the run has no time at all, not even a lower bound (the child died,
    # or re raised); None for a measured run.
    unmeasured: str | None = None


def _grow(time_at, kind: str, largest_n: int, budget_s: float, timeout_s: float) -> list[Run]:
    """Runs along pump_counts, up to the first one over the budget (or the deadline)."""
    runs = []
    for n in pump_counts(kind, largest_n):
        run = time_at(n, timeout_s)
        if run is None:
            break
        runs.append(run)
        if run.unmeasured or run.seconds > budget_s:
            break   # past a crash (out of memory, say) a longer input will not fare better
    return runs


def _bisect(time_at, runs: list[Run], budget_s: float, timeout_s: float) -> list[Run]:
    """Extra runs between the last one under the budget and the first one far
    over it, until one lands between budget_s and OVERSHOOT_FACTOR * budget_s.

    Each extra run is stopped at that upper bound: a longer one could not be
    the proof anyway, so waiting for it would only cost time.
    """
    ceiling = OVERSHOOT_FACTOR * budget_s
    if len(runs) < 2 or runs[-1].unmeasured or runs[-1].seconds <= budget_s:
        return []
    if not (runs[-1].killed or runs[-1].seconds > ceiling):
        return []
    low, high = runs[-2].n, runs[-1].n
    extra = []
    while high - low > 1:
        run = time_at((low + high) // 2, min(timeout_s, ceiling))
        if run is None:
            break
        extra.append(run)
        if run.unmeasured:
            break
        if run.seconds <= budget_s:
            low = run.n
        elif run.killed or run.seconds > ceiling:
            high = run.n
        else:
            break
    return extra


def _fit_runs(runs: list[Run], up_to_n: float) -> list[Run]:
    """Completed runs of at least FIT_FLOOR_S, up to up_to_n pumps, by length."""
    return sorted((run for run in runs if not (run.killed or run.unmeasured)
                   and run.n <= up_to_n and run.seconds >= FIT_FLOOR_S), key=lambda run: run.n)


def _fill_for_fit(time_at, runs: list[Run], budget_s: float, timeout_s: float) -> list[Run]:
    """Extra runs at lengths between those measured, below the proof run,
    until FIT_MIN_POINTS runs pass FIT_FLOOR_S (at most MAX_FIT_RUNS).

    Each goes into the widest gap, in ratio of pump counts, between the
    runs over the floor and the longest run under it, so each costs less
    than the proof run. Pump counts one apart leave no gap (an exponential
    pump grows one pump at a time); its fit then rests on what there is."""
    chosen = choose_proof_run(runs, budget_s)
    if chosen is None:
        return []
    extra: list[Run] = []
    for _ in range(MAX_FIT_RUNS):
        done = runs + extra
        strong = {run.n for run in _fit_runs(done, chosen.n)}
        if len(strong) >= FIT_MIN_POINTS:
            break
        weak = [run.n for run in done if not (run.killed or run.unmeasured)
                and run.n < chosen.n and run.seconds < FIT_FLOOR_S]
        anchors = sorted(strong | {chosen.n} | ({max(weak)} if weak else set()))
        gaps = [(high / low, low, high) for low, high in zip(anchors, anchors[1:])
                if high - low > 1]
        if not gaps:
            break
        _, low, high = max(gaps)
        run = time_at(min(max(round(math.sqrt(low * high)), low + 1), high - 1), timeout_s)
        if run is None or run.unmeasured:
            break
        extra.append(run)
    return extra


def choose_proof_run(runs: list[Run], budget_s: float) -> Run | None:
    """The run a proof should rest on: the shortest completed run between the
    budget and OVERSHOOT_FACTOR times it; else the shortest completed run over
    the budget; else the shortest killed one (only a lower bound); else None."""
    over = sorted((run for run in runs if run.seconds > budget_s), key=lambda run: run.n)
    completed = [run for run in over if not run.killed]
    landed = [run for run in completed if run.seconds <= OVERSHOOT_FACTOR * budget_s]
    for choice in (landed, completed, over):
        if choice:
            return choice[0]
    return None


def _proof(mode: str, pump: Pump, runs: list[Run], budget_s: float) -> Proof:
    """The curve up to the proof run (completed runs only, by length), then the proof."""
    chosen = choose_proof_run(runs, budget_s)
    limit = math.inf if chosen is None else chosen.n
    measured = [run for run in runs if not (run.killed or run.unmeasured)]
    below = sorted((run for run in measured if run.n < limit), key=lambda run: run.n)
    curve = below + ([chosen] if chosen is not None else [])
    stopped_at = chosen.seconds if chosen is not None and chosen.killed else None
    # the runs over FIT_FLOOR_S (the proof run too, when it completed) when
    # there are two at least; else every run below the proof run, as before
    strong = _fit_runs(runs, limit)
    fitted = strong if len({run.n for run in strong}) >= 2 else below
    if pump.kind == EXPONENTIAL:
        # one pump at a time: every completed run up to the proof run, for the
        # median of the step ratios (see describe_growth)
        fitted = sorted((run for run in measured if run.n <= limit), key=lambda run: run.n)
    growth = describe_growth(pump.kind, [(run.chars, run.seconds) for run in fitted],
                             len(pump.pump), stopped_at)
    unmeasured = [run for run in runs if run.unmeasured]
    if unmeasured:
        growth += (f"; on the {unmeasured[0].chars:,}-character input {unmeasured[0].unmeasured}, "
                   "so that run is not measured")
    return Proof(call=f"re.{mode}", curve=tuple((run.chars, run.seconds) for run in curve),
                 proven=chosen is not None, growth=growth, stopped=stopped_at is not None)


def _check_arguments(mode: str, pump: Pump, budget_s: float, cap_chars: int,
                     per_try_timeout_s: float) -> None:
    if mode not in MODES:
        raise ValueError(f"mode must be one of {', '.join(MODES)}, not {mode!r}")
    if pump.kind not in KINDS:
        raise ValueError(f"pump kind must be one of {', '.join(KINDS)}, not {pump.kind!r}")
    if not pump.pump and pump.kind != FINITE:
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
    if kind == POLYNOMIAL:
        return n * 2
    if n < EXPONENTIAL_SINGLE_STEPS:
        return n + 1
    return n + n // 8


def describe_growth(kind: str, curve, pump_chars: int, stopped_at: float | None = None) -> str:
    """Fit the slowest runs of the curve: "x2.0 per +1 chars" or "~n^2.0".

    Exponential: the factor the time grows by per added pump. Polynomial: the
    slope of log(time) over log(length), i.e. k in time ~ n^k.
    """
    slow = [(chars, seconds) for chars, seconds in curve if seconds >= NOISE_FLOOR_S]
    points = slow[-FIT_POINTS:]
    if len({chars for chars, _ in points}) < 2 and stopped_at is not None:
        # the runs were not too fast: the one that proved it was killed at the limit
        return (f"not fitted: the proof run was stopped at the {stopped_at:g} s limit (its time is "
                f"a lower bound), and fewer than 2 shorter runs took over "
                f"{NOISE_FLOOR_S * 1000:g} ms, too few to fit a curve")
    if len({chars for chars, _ in points}) < 2:
        text = f"too fast to fit (fewer than 2 runs over {NOISE_FLOOR_S * 1000:g} ms)"
    elif kind == EXPONENTIAL:
        text = f"x{exponential_median_ratio(slow[-EXPONENTIAL_FIT_POINTS:], pump_chars):.1f} per +{pump_chars} chars"
    else:
        text = f"~n^{polynomial_degree(points):.1f}"
    if stopped_at is not None:
        text += f" (proof run stopped at the {stopped_at:g} s limit: its time is a lower bound)"
    return text


def exponential_median_ratio(points, pump_chars: int) -> float:
    """The median growth per pump_chars added characters, over consecutive runs.

    One run disturbed by the machine (a CPU frequency step, a cache flush)
    bends a least-squares line through a few points: on E2B a base-2 pump
    once read x2.8. Each step's own ratio is a separate estimate, and their
    median ignores a minority of disturbed ones."""
    ratios = sorted((later / earlier) ** (pump_chars / (longer - shorter))
                    for (shorter, earlier), (longer, later) in zip(points, points[1:])
                    if longer > shorter)
    middle = len(ratios) // 2
    return ratios[middle] if len(ratios) % 2 else (ratios[middle - 1] + ratios[middle]) / 2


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
