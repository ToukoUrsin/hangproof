"""Differential fuzzing: thousands of random regexes, each judged by CPython's own re.

hangproof makes three kinds of claim, and each one is checked here by something
hangproof does not control:

* Every verdict. The static analysis must not crash, must finish inside its
  time safety net, must give the same Result twice in one process and under
  another hash seed, must call a pattern INVALID exactly when re.compile
  rejects it, and must never call SAFE a pattern with a backreference or a
  conditional, which it does not analyse.
* SAFE. Generic attacks (a long run of each alphabet character, of each
  pair of letters and of a word with its separator such as "a ", after a few
  heads and before a few killers, about 20,000 characters each, plus a few
  plain runs of 100,000) are timed in a separate interpreter that is killed
  when a run overruns. A run of 1 s of CPU or more, confirmed in a fresh
  interpreter (the faster of two runs), is a FALSE SAFE. Every time here is
  CPU time, as in the verdicts it checks. Short of that, if the slowest attack
  takes three times as long at 20,000 characters as at 10,000, the pattern
  is SUPERLINEAR: SAFE promises linear time, and that growth is quadratic.
  These attacks hit the static SAFE (prove=False); each one they break is
  checked again with the default check, whose measured sweep runs before a
  SAFE stands, and only a SAFE that survives it is a broken promise.
* A verified fix. The rewrite and the original are compared again on 50,000
  fresh strings (another seed, plus strings hangproof's own sampler never
  makes: every short string over the alphabet, random strings, and one or two
  edits of walks of either pattern), and every attack the fix claims to
  defuse is timed on it at four times the length the fixer measured (a
  finite attack, which has nothing to repeat, at its own length). Any
  difference, or a run of 1 s or more, is a FALSE FIX. A rewrite whose fresh
  analysis says "safe" also gets the generic attacks, like any SAFE verdict.

    python3 -m bench.fuzz [--patterns 5000] [--seed 20261219] [--workers 8]

writes bench/fuzz.json: counts of every outcome and the first counterexamples
of each kind, each with its pattern, flags and mode so it can be replayed.
"""
from __future__ import annotations

import argparse
import dataclasses
import itertools
import json
import multiprocessing
import os
import platform
import queue
import random
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from re import _constants as sre
from re import _parser

from hangproof.ambiguity import BUDGET_EXCEEDED, TIME_SAFETY_NET, TIME_SAFETY_NET_S
from hangproof.api import check
from hangproof.fix import DEFAULT_ATTACK_CHARS
from hangproof.generate import StringGenerator, parse_tree
from hangproof.model import Result, Verdict

from bench.measure import HANG_SECONDS

MODES = ("search", "match", "fullmatch")
LETTERS = "abc"
# The letters, plus one character for each thing a generated class or flag
# treats differently: 'A' for IGNORECASE, '0' for \d, ' ' for \s and \W,
# '\n' for '.', '$' and MULTILINE, the separators and terminators of
# delimited word lists (, - : .), and '!', which no generated class names.
ALPHABET = "abcA0 \n,-:.!"
# Each flag set with its weight; most real patterns carry no flags.
FLAG_CHOICES = ((0, 12), (re.I, 2), (re.M, 2), (re.S, 1), (re.A, 1), (re.I | re.M, 1))

ATTACK_CHARS = 20_000
ATTACK_HEADS = ("", "a", "b", "c")
# Every alphabet character but the killer '!', then every ordered pair of
# distinct letters (overlapping alternatives such as (ab|a)* need a pair),
# then a word and its separator: a list like "a a a ...!" walks a pattern
# such as \b(\w+\s+)*\w+\. one word at a time, at every word boundary.
ATTACK_UNITS = ("a", "b", "c", "A", "0", " ", "\n", "ab", "ac", "ba", "bc", "ca", "cb",
                "a ", "a,", "a-", "a:", "ab ", "ab,", "ab-", "ab:")
ATTACK_KILLERS = ("", "!", "\n", "a", "b", "c", "0")
# Nested bounded repeats such as (a{1,5}){1,5}b cost a large but fixed amount
# at every start of re.search, so their time grows only linearly and takes
# far more than 20,000 characters to reach a second: a few plain runs are
# also tried at 100,000.
LONG_ATTACK_CHARS = 100_000
LONG_ATTACK_UNITS = ("a", "0", "ab", "a ")
LONG_ATTACK_KILLERS = ("", "!")
# A screening run is killed a little after the hang line, so that the runs
# just over it still report a measured time.
SCREEN_KILL_S = 1.5
# Slow screening runs are confirmed one by one in fresh interpreters; past
# this many unconfirmed ones the rest are noise of the same kind.
MAX_CONFIRMATIONS = 3
CONFIRM_KILL_S = 2 * HANG_SECONDS
# Below this a run's time is mostly timer and interpreter noise, so a growth
# ratio means nothing; a linear match of 20,000 characters takes well under it.
GROWTH_FLOOR_S = 0.05
SUPERLINEAR_RATIO = 3.0
QUIET_RUNS = 3

# How long Matcher.close() waits for its reader thread after the kill.
READER_JOIN_S = 1.0

FRESH_SAMPLE = 50_000
COMPARE_KILL_S = 0.5
# A rewrite killed at COMPARE_KILL_S where the original answered is timed
# again alone, with the pool closed: under eight workers a rewrite as slow as
# its original (both about 3.2 s of CPU) was killed while the original was not.
RECHECK_KILL_S = 30.0
# Alone, a rewrite that answers alike counts only if it is this much slower
# and still past COMPARE_KILL_S.
SLOWER_FACTOR = 2.0
# Texts with no answer from the rewrite that are timed again, shortest first.
MAX_RECHECKED_TEXTS = 3
# Past this many killed comparisons the original is too slow to judge the
# rewrite on; the strings compared so far are reported as such.
MAX_UNDECIDED = 40
FIX_ATTACK_CHARS = 4 * DEFAULT_ATTACK_CHARS
MAX_FIX_PUMPS = 3

# check() stops its own analysis at the time safety net; more than this
# means some stage runs outside the budget that is supposed to bound it.
ANALYSIS_LIMIT_S = TIME_SAFETY_NET_S + 2.0
# A whole case (two analyses, a fix with its own verification, the
# attacks) that runs longer than this is reported as stuck.
CASE_LIMIT_S = 300.0
EXAMPLES_PER_KIND = 20
FUZZ_SEED = 20261219
# Two hash seeds for the same analyses: str hashing decides set and dict
# order, the most likely source of results that differ between runs.
HASH_SEEDS = ("1", "2")

FINDING_KINDS = ("crash", "nondeterministic", "nondeterministic_across_hash_seeds",
                 "over_time_limit", "stuck", "invalid_mismatch", "unanalysed_called_safe",
                 "static_false_safe", "static_superlinear_safe",
                 "false_safe_after_sweep", "superlinear_safe_after_sweep",
                 "false_fix_disagrees", "false_fix_slow",
                 "false_safe_in_fix", "superlinear_safe_in_fix",
                 # the fuzz's own matcher process died on this case: no verdict either way
                 "matcher_error")
# A static SAFE (check with prove=False, the CLI's --no-prove) that the default
# check, with its measured sweep, no longer calls SAFE: reported, but not a
# broken promise of the default check.
STATIC_ONLY_KINDS = ("static_false_safe", "static_superlinear_safe")


@dataclass(frozen=True)
class Case:
    """One generated regex and the call it is checked under."""

    number: int
    pattern: str
    flags: int
    mode: str


@dataclass(frozen=True)
class Finding:
    """A broken promise, with what is needed to replay it."""

    kind: str
    case: Case
    detail: str
    # For a growth finding made while other workers loaded the machine: the
    # (pattern, shape, detail prefix) to time again alone before it counts.
    retime: tuple | None = None
    # For a rewrite that gave no answer where the original did, under load:
    # the (original, rewrite, texts) to run again alone before it counts.
    recheck: tuple | None = None


# --- the pattern generator --------------------------------------------------

class PatternGenerator:
    """Random regexes over LETTERS, reproducible from one random.Random.

    Patterns stay short (a few atoms, nesting depth 3) so that a
    counterexample can be read and replayed by hand, and they use every
    construct the analysis has a rule for: classes, alternation, groups,
    greedy, lazy and possessive quantifiers, atomic groups, anchors, \\b,
    lookarounds, and the backreferences and conditionals it must refuse.
    """

    MAX_DEPTH = 3
    CLASSES = ("[ab]", "[bc]", "[^a]", "[a-c]", ".", r"\w", r"\W", r"\d", r"\s")
    # Word lists: an optional guard, then (word separator) repeated, then a
    # last word and a terminator, as in \b(\w+\s+)*\w+\. .
    LIST_GUARDS = ("", r"\b", r"(?<!\w)", r"(?<![a-c])", "^")
    LIST_WORDS = (r"\w+", r"[a-c]+", r"[ab]+", r"\w*", "a+")
    LIST_SEPARATORS = (r"\s+", r"\s*", " ", ",", "-", ":", r"[ ,]+", r"\W+", r",\s*")
    LIST_REPEATS = ("*", "+", "{1,3}")
    LIST_TERMINATORS = (r"\.", ",", "-", ":", "!", "$", "")
    # Nested small bounded repeats, as in (a{1,5}){1,5}b.
    BOUNDED_BODIES = ("a", "[ab]", r"\w", r"\d", ".", "(?:ab)")
    BOUNDED_FOLLOWERS = ("a", "b", "c", r"\.", ",", "!", "")
    ANCHORS = ("^", "$", r"\A", r"\Z", r"\b", r"\B")
    LOOKBEHINDS = ("(?<=a)", "(?<!b)")
    GROUP_OPENERS = ("(", "(?:", "(?>")
    LOOKAHEAD_OPENERS = ("(?=", "(?!")
    QUANTIFIERS = ("*", "+", "?", "{2}", "{0,2}", "{1,3}", "{2,}")
    QUANTIFIER_MODIFIERS = (("", 7), ("?", 2), ("+", 2))   # greedy, lazy, possessive
    QUANTIFIED_SHARE = 0.45

    def __init__(self, rng: random.Random):
        self._rng = rng
        self._closed_groups = 0

    def pattern(self) -> str:
        self._closed_groups = 0
        return self._alternation(depth=0)

    def _alternation(self, depth: int) -> str:
        branches = self._rng.choices((1, 2, 3), weights=(6, 3, 1))[0]
        return "|".join(self._sequence(depth) for _ in range(branches))

    def _sequence(self, depth: int) -> str:
        items = self._rng.choices((1, 2, 3, 4), weights=(3, 4, 2, 1))[0]
        return "".join(self._item(depth) for _ in range(items))

    def _item(self, depth: int) -> str:
        nests = depth < self.MAX_DEPTH
        kinds = ("literal", "class", "group", "lookahead", "lookbehind", "anchor",
                 "backreference", "conditional", "word list", "nested bounded")
        weights = (8, 5, 6 if nests else 0, 1 if nests else 0, 1, 2, 1, 1 if nests else 0,
                   2 if nests else 0, 2 if nests else 0)
        kind = self._rng.choices(kinds, weights=weights)[0]
        if kind == "literal":
            return self._quantified(self._rng.choice(LETTERS))
        if kind == "class":
            return self._quantified(self._rng.choice(self.CLASSES))
        if kind == "group":
            return self._quantified(self._group(depth))
        if kind == "lookahead":
            return self._rng.choice(self.LOOKAHEAD_OPENERS) + self._alternation(depth + 1) + ")"
        if kind == "lookbehind":
            return self._rng.choice(self.LOOKBEHINDS)
        if kind == "anchor":
            return self._rng.choice(self.ANCHORS)
        if kind == "backreference":
            return self._backreference()
        if kind == "word list":
            return self._word_list()
        if kind == "nested bounded":
            return self._nested_bounded()
        return self._conditional(depth)

    def _word_list(self) -> str:
        word = self._rng.choice(self.LIST_WORDS)
        repeated = self._capturing_or_not(word + self._rng.choice(self.LIST_SEPARATORS))
        return (self._rng.choice(self.LIST_GUARDS) + repeated + self._rng.choice(self.LIST_REPEATS)
                + word + self._rng.choice(self.LIST_TERMINATORS))

    def _nested_bounded(self) -> str:
        inner = self._rng.choice(self.BOUNDED_BODIES) + self._small_bounds()
        return (self._capturing_or_not(inner) + self._small_bounds()
                + self._rng.choice(self.BOUNDED_FOLLOWERS))

    def _small_bounds(self) -> str:
        low = self._rng.randint(0, 2)
        return f"{{{low},{self._rng.randint(max(low, 2), 6)}}}"

    def _capturing_or_not(self, body: str) -> str:
        if self._rng.random() < 0.5:
            self._closed_groups += 1
            return f"({body})"
        return f"(?:{body})"

    def _group(self, depth: int) -> str:
        opener = self._rng.choice(self.GROUP_OPENERS)
        body = self._alternation(depth + 1)
        # A group may only be referred to once it is closed; counting it
        # afterwards keeps the backreferences valid.
        if opener == "(":
            self._closed_groups += 1
        return opener + body + ")"

    def _backreference(self) -> str:
        if not self._closed_groups:
            return self._rng.choice(LETTERS)
        return "\\" + str(self._rng.randint(1, self._closed_groups))

    def _conditional(self, depth: int) -> str:
        if not self._closed_groups:
            return self._rng.choice(LETTERS)
        group = self._rng.randint(1, self._closed_groups)
        return f"(?({group}){self._sequence(depth + 1)}|{self._sequence(depth + 1)})"

    def _quantified(self, atom: str) -> str:
        if self._rng.random() >= self.QUANTIFIED_SHARE:
            return atom
        modifiers, weights = zip(*self.QUANTIFIER_MODIFIERS)
        modifier = self._rng.choices(modifiers, weights=weights)[0]
        return atom + self._rng.choice(self.QUANTIFIERS) + modifier


def generate_cases(seed: int, count: int) -> list[Case]:
    """count distinct (pattern, flags, mode) cases, the same for the same seed."""
    rng = random.Random(seed)
    generator = PatternGenerator(rng)
    flag_values, flag_weights = zip(*FLAG_CHOICES)
    seen: set[tuple[str, int, str]] = set()
    cases: list[Case] = []
    # Tiny patterns repeat often; the bound only stops a seed that cannot
    # produce count distinct cases from looping for ever.
    for _ in range(count * 20):
        if len(cases) == count:
            break
        key = (generator.pattern(), rng.choices(flag_values, flag_weights)[0], rng.choice(MODES))
        if key not in seen:
            seen.add(key)
            cases.append(Case(len(cases), *key))
    return cases


# --- a killable matcher, independent of hangproof ----------------------------

# The child reads one request per line, [calls, shapes], and answers one line
# per call per shape as soon as it is done, so the parent always knows which
# call a stuck child is in. A text travels as its shape, head + unit * count
# + tail, so a 20,000-character attack costs a few bytes on the pipe. An
# exception raised by re itself is an answer too, named in the third field:
# CPython 3.12.3 raises SystemError ("The span of capturing group is wrong")
# for some valid patterns with atomic groups, such as
# (?>(a{1,3}){2,}|\sa){1,3}+ on fuzz case 3374's strings.
_CHILD_SOURCE = """\
import json, re, sys, time
for line in sys.stdin:
    calls, shapes = json.loads(line)
    methods = [getattr(re.compile(pattern, flags), mode) for pattern, flags, mode in calls]
    for head, unit, count, tail in shapes:
        text = head + unit * count + tail
        for method in methods:
            found = error = None
            start = time.process_time()
            try:
                found = method(text)
            except Exception as raised:
                error = type(raised).__name__
            seconds = time.process_time() - start
            print(json.dumps([seconds, found.regs if found else None, error]), flush=True)
"""


@dataclass(frozen=True)
class Run:
    """One re call made in the child: its CPU time there, and Match.regs
    (None: no match), or the name of the exception re raised."""

    seconds: float
    regs: tuple | None
    killed: bool = False
    error: str | None = None


def shape_text(shape) -> str:
    head, unit, count, tail = shape
    return head + unit * count + tail


def plain(text: str) -> tuple[str, str, int, str]:
    """The shape of a text that is sent as it is."""
    return (text, "", 0, "")


class Matcher:
    """A separate interpreter that makes re calls and is killed when one overruns.

    A backtracking re call holds the GIL inside C code, so only killing its
    process stops it. This is deliberately not hangproof.prove.ChildMatcher:
    an oracle that shared its timing code with the tool it checks would share
    that code's bugs too. Answers are read by a thread into a queue, which,
    unlike select() on a pipe, also works on Windows.
    """

    def __init__(self) -> None:
        self._process: subprocess.Popen | None = None
        self._lines: queue.Queue | None = None
        self._reader: threading.Thread | None = None
        self._errors = None   # the child's stderr, kept to explain an unexpected exit

    def __enter__(self) -> Matcher:
        return self

    def __exit__(self, *exc_info) -> None:
        self.close()

    def close(self) -> None:
        if self._process is None:
            return
        self._process.kill()
        self._process.wait()
        # The kill ends the child's output, so the reader stops; closing the
        # pipe under a reader still inside readline() would raise in its thread.
        self._reader.join(READER_JOIN_S)
        self._process.stdin.close()
        self._process.stdout.close()
        self._errors.close()
        self._process = self._lines = self._reader = self._errors = None

    def run(self, calls, shapes, kill_s: float, max_kills: int | None = None) -> list[list]:
        """For each shape, one Run per call, in order.

        A call still running after kill_s is killed with its process and
        recorded as killed; the later calls on that text are not made (None),
        and the next texts go to a fresh process. After max_kills kills the
        remaining texts are not run, so the list can be shorter than shapes.
        """
        rows: list[list] = []
        kills = 0
        while len(rows) < len(shapes):
            pending = shapes[len(rows):]
            self._send([calls, pending])
            for _ in pending:
                row = self._read_row(len(calls), kill_s)
                rows.append(row)
                if self._process is None:
                    break
            kills += self._process is None
            if max_kills is not None and kills >= max_kills:
                break
        return rows

    def _read_row(self, width: int, kill_s: float) -> list:
        row: list = []
        for _ in range(width):
            line = self._next_line(kill_s)
            if line is None:
                self.close()
                row.append(Run(kill_s, None, killed=True))
                return row + [None] * (width - len(row))
            seconds, regs, error = json.loads(line)
            row.append(Run(seconds, None if regs is None else tuple(map(tuple, regs)), error=error))
        return row

    def _send(self, request: list) -> None:
        if self._process is None:
            self._start()
        self._process.stdin.write(json.dumps(request).encode("utf-8") + b"\n")
        self._process.stdin.flush()

    def _start(self) -> None:
        # -I: no PYTHON* variables, user site or current directory, so the
        # child runs the standard library's re and nothing else.
        # stderr goes to a file, not a pipe: nobody reads it while the child
        # runs, and a full pipe would block the child mid-answer.
        self._errors = tempfile.TemporaryFile()
        self._process = subprocess.Popen([sys.executable, "-I", "-c", _CHILD_SOURCE],
                                         stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                         stderr=self._errors)
        self._lines = queue.Queue()
        self._reader = threading.Thread(target=_copy_lines, args=(self._process.stdout, self._lines),
                                        daemon=True)
        self._reader.start()

    def _next_line(self, kill_s: float) -> bytes | None:
        """The next answer, or None when none came within kill_s."""
        try:
            line = self._lines.get(timeout=kill_s)
        except queue.Empty:
            return None
        if line is None:
            code = self._process.wait()
            self._errors.seek(0)
            last = (self._errors.read().decode("utf-8", "replace").strip().splitlines() or [""])[-1]
            self.close()
            raise ChildProcessError(f"the matcher process exited with code {code}: {last}")
        return line


def _copy_lines(stream, lines: queue.Queue) -> None:
    for line in iter(stream.readline, b""):
        lines.put(line)
    lines.put(None)


def confirmed_seconds(pattern: str, flags: int, mode: str, text: str) -> float:
    """The faster of two runs in fresh interpreters, in CPU seconds. A run
    stopped by its CPU limit needs no repeat: it spent twice the hang line."""
    first = cpu_seconds(pattern, flags, mode, text)
    if first < HANG_SECONDS or first >= CONFIRM_KILL_S:
        return first
    return min(first, cpu_seconds(pattern, flags, mode, text))


# The CPU time of one re call in a fresh interpreter (-I: the standard
# library's re and nothing else), stopped by SIGPROF at a CPU limit. CPU time,
# like the verdicts it checks: on a busy machine wall time also counts the
# programs it shares the CPU with, and would make a 0.6 s match look like a hang.
_CPU_TIMER = """\
import json, re, signal, sys, time
pattern, flags, mode, text, limit = json.load(sys.stdin)
call = getattr(re.compile(pattern, flags), mode)
signal.setitimer(signal.ITIMER_PROF, limit)
start = time.process_time()
call(text)
print(time.process_time() - start)
"""
# A wall-clock backstop for a child that gets almost no CPU at all.
CPU_TIMER_WALL_FACTOR = 10


def cpu_seconds(pattern: str, flags: int, mode: str, text: str) -> float:
    """CPU seconds of re.<mode>(pattern, text): CONFIRM_KILL_S when the CPU
    limit stopped it, 0.0 when only the wall backstop did (nothing measured)."""
    payload = json.dumps([pattern, flags, mode, text, CONFIRM_KILL_S])
    try:
        done = subprocess.run([sys.executable, "-I", "-c", _CPU_TIMER], input=payload,
                              capture_output=True, text=True,
                              timeout=CPU_TIMER_WALL_FACTOR * CONFIRM_KILL_S)
    except subprocess.TimeoutExpired:
        return 0.0
    if done.returncode == -signal.SIGPROF:
        return CONFIRM_KILL_S
    if done.returncode != 0:
        return 0.0   # re itself raised (see _CHILD_SOURCE): no time to vouch for
    return float(done.stdout)


# --- promise 1: every verdict ----------------------------------------------

def fingerprint(result: Result) -> str:
    """The whole Result as canonical JSON, so results made in two processes
    can be compared as text."""
    return json.dumps(dataclasses.asdict(result), sort_keys=True, default=str)


def compiles(case: Case) -> bool:
    try:
        re.compile(case.pattern, case.flags)
    except (re.error, ValueError, TypeError, OverflowError, RecursionError):
        return False
    return True


def has_unanalysed_construct(case: Case) -> bool:
    """Whether CPython's own parse tree holds a backreference or a conditional."""
    return any(op in (sre.GROUPREF, sre.GROUPREF_EXISTS)
               for op in _opcodes(_parser.parse(case.pattern, case.flags)))


def _opcodes(items):
    for op, argument in items:
        yield op
        for nested in _subpatterns(argument):
            yield from _opcodes(nested)


def _subpatterns(value):
    """Every parse sequence inside a node's argument, however it is nested."""
    if isinstance(value, _parser.SubPattern):
        yield value
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _subpatterns(item)


@dataclass(frozen=True)
class Static:
    """One case's static check: its Result (None when it crashed), the
    fingerprint the hash-seed comparison uses, and the promises it broke."""

    result: Result | None
    fingerprint: str
    findings: tuple[Finding, ...]


def _check_static(case: Case) -> Result:
    return check(case.pattern, case.flags, case.mode, prove=False, fix=False)


def _crash_fingerprint(error: Exception) -> str:
    return f"crash: {type(error).__name__}"


def static_findings(case: Case) -> Static:
    """check(prove=False, fix=False) twice, and every promise a verdict makes."""
    try:
        # CPU time, as the analysis' own safety net counts it: on a loaded
        # machine wall time grows with the other programs, not with the analysis
        start = time.process_time()
        first = _check_static(case)
        seconds = time.process_time() - start
        second = _check_static(case)
    except Exception as error:   # any exception escaping check() is a crash, whatever its type
        return Static(None, _crash_fingerprint(error),
                      (Finding("crash", case, traceback.format_exc(limit=-4)),))
    findings = []
    if fingerprint(first) != fingerprint(second):
        findings.append(Finding("nondeterministic", case, "two calls in one process differ"))
    if seconds > ANALYSIS_LIMIT_S:
        findings.append(Finding("over_time_limit", case, f"static analysis took {seconds:.1f} s"))
    valid = compiles(case)
    if valid == (first.verdict is Verdict.INVALID):
        findings.append(Finding("invalid_mismatch", case, f"re.compile {'accepts' if valid else 'rejects'} "
                                                          f"it, verdict {first.verdict.value}"))
    if first.verdict is Verdict.SAFE and has_unanalysed_construct(case):
        findings.append(Finding("unanalysed_called_safe", case, "backreference or conditional called safe"))
    return Static(first, fingerprint(first), tuple(findings))


def hash_seed_fingerprint(case: Case) -> str:
    """The static Result's fingerprint, or the crash's type, for the hash-seed comparison."""
    try:
        return fingerprint(_check_static(case))
    except Exception as error:   # a crash is compared like any other outcome
        return _crash_fingerprint(error)


# --- promise 2: SAFE ----------------------------------------------------------

def attack_shapes(chars: int = ATTACK_CHARS) -> list[tuple[str, str, int, str]]:
    """head + unit * n + killer at about chars characters, for every
    combination, then the few plain runs at LONG_ATTACK_CHARS (scaled with
    chars, so a shorter screening stays proportionally shorter)."""
    shapes = []
    for head, unit, killer in itertools.product(ATTACK_HEADS, ATTACK_UNITS, ATTACK_KILLERS):
        if killer != unit:
            shapes.append(_shape(head, unit, killer, chars))
    long_chars = chars * LONG_ATTACK_CHARS // ATTACK_CHARS
    for unit, killer in itertools.product(LONG_ATTACK_UNITS, LONG_ATTACK_KILLERS):
        shapes.append(_shape("", unit, killer, long_chars))
    return shapes


def _shape(head: str, unit: str, killer: str, chars: int) -> tuple[str, str, int, str]:
    return (head, unit, (chars - len(head) - len(killer)) // len(unit), killer)


@dataclass(frozen=True)
class AttackReport:
    """What the generic attacks did to one pattern."""

    attacks: int
    hang: str | None      # a confirmed run of HANG_SECONDS or more
    growth: str | None    # else: the slowest attack's time grew super-linearly with its length
    growth_shape: tuple | None = None   # the attack whose growth that is


def attack_generically(pattern: str, flags: int, mode: str, matcher: Matcher,
                       chars: int = ATTACK_CHARS) -> AttackReport:
    """Every attack shape on pattern, then a confirmed hang or growth if any.

    Screening stops at the first killed run: a pattern that one attack hangs
    needs no second counterexample.
    """
    shapes = attack_shapes(chars)
    rows = matcher.run([(pattern, flags, mode)], shapes, SCREEN_KILL_S, max_kills=1)
    slowest_first = sorted(((row[0].seconds, shape) for shape, row in zip(shapes, rows)), reverse=True)
    for seconds, shape in slowest_first[:MAX_CONFIRMATIONS]:
        if seconds < HANG_SECONDS:
            break
        confirmed = confirmed_seconds(pattern, flags, mode, shape_text(shape))
        if confirmed >= HANG_SECONDS:
            return AttackReport(len(rows), f"re.{mode} took {confirmed:.2f} s on {_spell(shape)}", None)
    if slowest_first and slowest_first[0][0] >= GROWTH_FLOOR_S:
        shape = slowest_first[0][1]
        growth = superlinear_growth(pattern, flags, mode, shape)
        if growth:
            return AttackReport(len(rows), None, growth, shape)
    return AttackReport(len(rows), None, None)


def superlinear_growth(pattern: str, flags: int, mode: str, shape, runs: int = 2) -> str | None:
    """How the attack's time grew from half its length to its full length,
    when it grew by SUPERLINEAR_RATIO or more; else None.

    A linear matcher doubles its time when the input doubles, a quadratic
    one quadruples it. A SAFE verdict promises the former, so a measured
    ratio of 3 or more breaks it even before any run reaches a second.
    Each length is timed runs times and the fastest run kept.
    """
    head, unit, count, tail = shape
    half = (head, unit, count // 2, tail)
    long_s = _best_of(runs, pattern, flags, mode, shape_text(shape))
    if long_s < GROWTH_FLOOR_S:
        return None
    short_s = _best_of(runs, pattern, flags, mode, shape_text(half))
    if long_s < SUPERLINEAR_RATIO * short_s:
        return None
    return (f"re.{mode} took {short_s:.3f} s on {_spell(half)} and {long_s:.3f} s on "
            f"{_spell(shape)}: x{long_s / short_s:.1f} for twice the length")


def _best_of(runs: int, pattern: str, flags: int, mode: str, text: str) -> float:
    """At a few hundredths of a second one busy tick is a large share of a
    run, so a growth ratio is taken from the fastest of several runs."""
    return min(cpu_seconds(pattern, flags, mode, text) for _ in range(runs))


def _spell(shape) -> str:
    head, unit, count, tail = shape
    return f"{head!r} + {unit!r} * {count} + {tail!r}"


# --- promise 3: a verified fix -------------------------------------------------

SHORT_STRINGS = (("ab", 10), (LETTERS, 6), (ALPHABET, 3))


def _short_strings() -> list[str]:
    """Every string over each alphabet of SHORT_STRINGS up to its length, the
    shortest first, so that a smaller sample keeps the shortest of every
    alphabet: most disagreements between two regexes show on short strings."""
    found = []
    for length in range(max(longest for _, longest in SHORT_STRINGS) + 1):
        for letters, longest in SHORT_STRINGS:
            if length <= longest:
                found += map("".join, itertools.product(letters, repeat=length))
    return found


def _attack_shaped(pumps) -> list[str]:
    """Each pump's attack at small sizes, with its own suffix, without it, and
    with each killer: near misses exactly where a rewrite changes behaviour."""
    found = []
    for pump in pumps:
        for n in range(24):
            for tail in (pump.suffix, "", *ATTACK_KILLERS):
                found.append(pump.prefix + pump.pump * n + tail)
    return found


def _edit(rng: random.Random, text: str) -> str:
    """text after one random edit: drop, insert or replace a character, double
    a slice (one more round of a loop), or swap two neighbours."""
    if not text:
        return rng.choice(ALPHABET)
    index = rng.randrange(len(text))
    edit = rng.randrange(5)
    if edit == 0:
        return text[:index] + text[index + 1:]
    if edit == 1:
        return text[:index] + rng.choice(ALPHABET) + text[index:]
    if edit == 2:
        return text[:index] + rng.choice(ALPHABET) + text[index + 1:]
    if edit == 3:
        end = rng.randint(index, len(text))
        return text[:end] + text[index:end] + text[end:]
    if index + 1 == len(text):
        return text + rng.choice(ALPHABET)
    return text[:index] + text[index + 1] + text[index] + text[index + 2:]


def _random_string(rng: random.Random) -> str:
    weights = [4 if ch in LETTERS else 1 for ch in ALPHABET]
    return "".join(rng.choices(ALPHABET, weights=weights, k=rng.randint(0, 24)))


def fresh_sample(original: str, rewrite: str, flags: int, pumps, size: int, seed) -> list[str]:
    """size distinct strings, none chosen the way the fixer chose its own.

    Walks of both patterns come from hangproof.generate under a seed the
    fixer never uses, and are only ever the base for one or two edits; the
    rest are exhaustive short strings, attack-shaped near misses and random
    strings over ALPHABET.
    """
    rng = random.Random(seed)
    texts = dict.fromkeys(_short_strings() + _attack_shaped(pumps))
    walkers = [StringGenerator(parse_tree(pattern, flags), seed) for pattern in (original, rewrite)]
    walks = [walk for walk in (rng.choice(walkers).matching() for _ in range(2_000)) if walk is not None]
    for _ in range(size * 4):
        if len(texts) >= size:
            break
        if walks and rng.random() < 0.5:
            text = rng.choice(walks)
            for _ in range(rng.randint(0, 2)):
                text = _edit(rng, text)
        else:
            text = _random_string(rng)
        texts.setdefault(text)
    return list(texts)[:size]


@dataclass(frozen=True)
class Comparison:
    compared: int
    disagreed: int
    undecided: int        # strings the original itself did not finish
    counterexample: str | None
    difference: str
    # texts where only the rewrite gave no answer: not yet a disagreement,
    # since the other workers' load can cause it (see RECHECK_KILL_S)
    unanswered: tuple[str, ...] = ()


def compare(original: str, rewrite: str, flags: int, mode: str, texts: list[str],
            matcher: Matcher) -> Comparison:
    """Run both patterns on every text; differ means a different match, span or
    group spans (spans only when the rewrite changed the number of groups, as
    the fixer itself does). No answer from the rewrite where the original gave
    one is kept apart in unanswered, for _rechecked_alone to settle."""
    same_groups = _same_groups(original, rewrite, flags)
    rows = matcher.run([(original, flags, mode), (rewrite, flags, mode)],
                       [plain(text) for text in texts], COMPARE_KILL_S, max_kills=MAX_UNDECIDED)
    undecided, differing, unanswered = 0, [], []
    for text, (old, new) in zip(texts, rows):
        if old.killed:
            undecided += 1
        elif new.killed:
            unanswered.append(text)
        elif _visible(old, same_groups) != _visible(new, same_groups):
            differing.append((text, old, new))
    unanswered = tuple(sorted(unanswered, key=len)[:MAX_RECHECKED_TEXTS])
    if not differing:
        return Comparison(len(rows), 0, undecided, None, "", unanswered)
    text, old, new = min(differing, key=lambda case: len(case[0]))
    difference = f"original {_describe(old)}, rewrite {_describe(new)}"
    return Comparison(len(rows), len(differing), undecided, text, difference, unanswered)


def _same_groups(original: str, rewrite: str, flags: int) -> bool:
    return re.compile(original, flags).groups == re.compile(rewrite, flags).groups


def _alone_difference(original: str, rewrite: str, flags: int, mode: str, text: str,
                      matcher: Matcher) -> str | None:
    """How the rewrite differs from the original on text with nothing else
    running: no answer where the original answers, another answer, or at
    least SLOWER_FACTOR times the CPU and past COMPARE_KILL_S (best of
    QUIET_RUNS); None when it is as good."""
    runs = []
    for _ in range(QUIET_RUNS):
        old, new = matcher.run([(original, flags, mode), (rewrite, flags, mode)], [plain(text)],
                               RECHECK_KILL_S)[0]
        if old.killed:
            return None   # the original gives no answer either: undecided, as in compare
        if new.killed:
            return (f"original {_describe(old)} in {old.seconds:.2f} s, rewrite no answer "
                    f"within {RECHECK_KILL_S:g} s, timed alone")
        same_groups = _same_groups(original, rewrite, flags)
        if _visible(old, same_groups) != _visible(new, same_groups):
            return f"original {_describe(old)}, rewrite {_describe(new)}, timed alone"
        runs.append((old.seconds, new.seconds))
        if not _slower(*runs[-1]):
            return None
    old_s, new_s = min(old for old, _ in runs), min(new for _, new in runs)
    if not _slower(old_s, new_s):
        return None
    return f"same answer, but the rewrite takes {new_s:.2f} s of CPU against {old_s:.2f} s, timed alone"


def _slower(old_s: float, new_s: float) -> bool:
    return new_s >= COMPARE_KILL_S and new_s > SLOWER_FACTOR * old_s


def _visible(run: Run, with_groups: bool):
    if run.error is not None:
        return ("raises", run.error)
    if run.regs is None:
        return None
    return run.regs if with_groups else run.regs[0]


def _describe(run: Run) -> str:
    if run.killed:
        return f"no answer within {run.seconds:g} s"
    if run.error is not None:
        return f"re raises {run.error}"
    return "no match" if run.regs is None else f"regs {run.regs}"


def fix_findings(case: Case, result: Result, sample_size: int, matcher: Matcher) -> tuple[dict, list[Finding]]:
    """Re-check a verified fix on a fresh sample and on its own attacks, longer."""
    fix = result.fix
    texts = fresh_sample(case.pattern, fix.pattern, case.flags, result.pumps, sample_size,
                         seed=f"fuzz-fresh-{case.number}")
    comparison = compare(case.pattern, fix.pattern, case.flags, case.mode, texts, matcher)
    stats = {"rewrite": fix.pattern, "residual": fix.residual, "compared": comparison.compared,
             "undecided": comparison.undecided, "disagreed": comparison.disagreed}
    stats["unanswered"] = len(comparison.unanswered)
    findings = []
    if comparison.disagreed:
        findings.append(Finding("false_fix_disagrees", case,
                                f"rewrite {fix.pattern!r} on {comparison.counterexample!r}: "
                                f"{comparison.difference}"))
    elif comparison.unanswered:
        findings.append(Finding("false_fix_disagrees", case,
                                f"rewrite {fix.pattern!r} gave no answer within {COMPARE_KILL_S:g} s "
                                f"where the original answered",
                                recheck=(case.pattern, fix.pattern, comparison.unanswered)))
    slowest = _slowest_attack_on(fix.pattern, case, result.pumps[:MAX_FIX_PUMPS], matcher)
    stats["attack_seconds"] = round(slowest, 4)
    if slowest >= HANG_SECONDS:
        findings.append(Finding("false_fix_slow", case, f"rewrite {fix.pattern!r} still takes "
                                                        f"{slowest:.2f} s on the original attack at "
                                                        f"{FIX_ATTACK_CHARS:,} chars"))
    if fix.residual == "safe":
        attacked = attack_generically(fix.pattern, case.flags, case.mode, matcher)
        stats["generic_attacks"] = attacked.attacks
        findings += _attack_findings(attacked, case, ("false_safe_in_fix", "superlinear_safe_in_fix"),
                                     fix.pattern, f"rewrite {fix.pattern!r}: ")
    return stats, findings


def _attack_findings(attacked: AttackReport, case: Case, kinds: tuple[str, str], pattern: str,
                     prefix: str = "") -> list[Finding]:
    """A Finding of kinds[0] for a confirmed hang, or of kinds[1] for
    super-linear growth of pattern's attack, to be timed again alone."""
    hang_kind, growth_kind = kinds
    if attacked.hang:
        return [Finding(hang_kind, case, prefix + attacked.hang)]
    if attacked.growth:
        return [Finding(growth_kind, case, prefix + attacked.growth,
                        retime=(pattern, attacked.growth_shape, prefix))]
    return []


def _safe_findings(attacked: AttackReport, case: Case, report: dict) -> list[Finding]:
    """What the generic attacks broke of a static SAFE, and whether the full check breaks it too.

    check(prove=False) is the analysis alone; the default check, which is
    what hangproof promises, also runs a measured sweep before a SAFE
    stands. So a static miss is checked again with the defaults, and only if
    that also says SAFE is the promise itself broken.
    """
    static = _attack_findings(attacked, case, ("static_false_safe", "static_superlinear_safe"),
                              case.pattern)
    if not static:
        return []
    try:
        swept = check(case.pattern, case.flags, case.mode, fix=False)
    except Exception:   # a crash of the full check is a crash like any other
        return static + [Finding("crash", case, "check(): " + traceback.format_exc(limit=-4))]
    report["verdict_after_sweep"] = swept.verdict.value
    if swept.verdict is not Verdict.SAFE:
        return static
    return static + _attack_findings(attacked, case, ("false_safe_after_sweep",
                                                      "superlinear_safe_after_sweep"), case.pattern)


def _fix_attack_shape(pump) -> tuple[str, str, int, str]:
    """The pump's attack at FIX_ATTACK_CHARS characters. A finite pump has
    nothing to repeat: its one fixed input is the attack, at its own length."""
    if not pump.pump:
        return (pump.prefix, "", 0, pump.suffix)
    count = (FIX_ATTACK_CHARS - len(pump.prefix) - len(pump.suffix)) // len(pump.pump)
    return (pump.prefix, pump.pump, count, pump.suffix)


def _slowest_attack_on(rewrite: str, case: Case, pumps, matcher: Matcher) -> float:
    shapes = [_fix_attack_shape(pump) for pump in pumps]
    rows = matcher.run([(rewrite, case.flags, case.mode)], shapes, SCREEN_KILL_S)
    slowest = 0.0
    for shape, (run,) in zip(shapes, rows):
        seconds = run.seconds
        if seconds >= HANG_SECONDS:
            seconds = confirmed_seconds(rewrite, case.flags, case.mode, shape_text(shape))
        slowest = max(slowest, seconds)
    return slowest


# --- one case, end to end -----------------------------------------------------

def examine(case: Case, sample_size: int = FRESH_SAMPLE, check_fixes: bool = True) -> dict:
    """Every check that applies to one case (the fix checks only with
    check_fixes); the report is plain JSON."""
    static = static_findings(case)
    result, findings = static.result, list(static.findings)
    report = {"case": dataclasses.asdict(case), "findings": findings, "attacks": 0, "fix": None,
              "verdict": result.verdict.value if result else "crash",
              "budget_stop": bool(result and {BUDGET_EXCEEDED, TIME_SAFETY_NET} & set(result.unsupported)),
              "fingerprint": static.fingerprint}
    if result is None:
        return report
    try:
        with Matcher() as matcher:
            if result.verdict is Verdict.SAFE:
                attacked = attack_generically(case.pattern, case.flags, case.mode, matcher)
                report["attacks"] = attacked.attacks
                findings += _safe_findings(attacked, case, report)
            elif result.verdict is Verdict.CAN_HANG and check_fixes:
                report["fix"] = _fix_report(case, sample_size, matcher, findings)
    except ChildProcessError as error:
        # The oracle failed, not hangproof: the case is listed, the run goes on.
        findings.append(Finding("matcher_error", case, str(error)))
    return report


def _fix_report(case: Case, sample_size: int, matcher: Matcher, findings: list) -> dict:
    try:
        fixed = check(case.pattern, case.flags, case.mode, prove=False, fix=True)
    except Exception:   # a crash in the fixer is a crash like any other
        findings.append(Finding("crash", case, "check(fix=True): " + traceback.format_exc(limit=-4)))
        return {"suggested": False, "verified": False}
    fix = fixed.fix
    report = {"suggested": fix is not None, "verified": bool(fix and fix.verified)}
    if report["verified"]:
        stats, fix_problems = fix_findings(case, fixed, sample_size, matcher)
        report.update(stats)
        findings.extend(fix_problems)
    return report


class _Stuck(BaseException):
    """A case ran past CASE_LIMIT_S. A BaseException, so that the handlers that
    turn a crash into a finding cannot swallow it."""


def _raise_stuck(signum, frame):
    raise _Stuck


def _examine_with_time_limit(job) -> dict:
    """examine() in a pool worker, cut off at CASE_LIMIT_S by SIGALRM.

    The cut-off can interrupt the analysis, which is Python code, but not a
    re call; those all run in Matcher's killable child, so the alarm always
    lands. SIGALRM exists only on POSIX, where the full fuzz runs.
    """
    case, sample_size, check_fixes = job
    signal.signal(signal.SIGALRM, _raise_stuck)
    signal.setitimer(signal.ITIMER_REAL, CASE_LIMIT_S)
    try:
        return examine(case, sample_size, check_fixes)
    except _Stuck:
        return {"case": dataclasses.asdict(case), "verdict": "stuck", "attacks": 0, "fix": None,
                "budget_stop": False, "fingerprint": "stuck",
                "findings": [Finding("stuck", case, f"case still running after {CASE_LIMIT_S:g} s")]}
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)


# --- the whole run ---------------------------------------------------------------

@contextmanager
def _hash_seed(seed: str):
    """Pool workers started inside get this PYTHONHASHSEED: a spawned
    interpreter fixes its str hashing from the environment at start-up."""
    before = os.environ.get("PYTHONHASHSEED")
    os.environ["PYTHONHASHSEED"] = seed
    try:
        yield
    finally:
        if before is None:
            del os.environ["PYTHONHASHSEED"]
        else:
            os.environ["PYTHONHASHSEED"] = before


def _pool(workers: int, hash_seed: str):
    context = multiprocessing.get_context("spawn")
    with _hash_seed(hash_seed):
        return context.Pool(workers)


def run(cases: list[Case], workers: int, sample_size: int, check_fixes: bool, checkpoint) -> None:
    """Every case examined under one hash seed and fingerprinted under another.

    checkpoint(reports) gets the reports so far, in case order, after every
    tenth of the cases and at the end, so a run stopped from outside still
    leaves its results behind.
    """
    with _pool(workers, HASH_SEEDS[1]) as pool:
        others = pool.map(hash_seed_fingerprint, cases, chunksize=8)
    reports: list[dict] = []
    with _pool(workers, HASH_SEEDS[0]) as pool:
        jobs = [(case, sample_size, check_fixes) for case in cases]
        for report in pool.imap_unordered(_examine_with_time_limit, jobs):
            case = cases[report["case"]["number"]]
            if report["fingerprint"] not in ("stuck", others[case.number]):
                report["findings"].append(Finding("nondeterministic_across_hash_seeds", case,
                                                  f"PYTHONHASHSEED {HASH_SEEDS[0]} and {HASH_SEEDS[1]} "
                                                  f"give different Results"))
            reports.append(report)
            if len(reports) % max(1, len(cases) // 10) == 0 and len(reports) < len(cases):
                print(f"fuzz: {len(reports)}/{len(cases)} cases", file=sys.stderr, flush=True)
                checkpoint(sorted(reports, key=lambda done: done["case"]["number"]))
    for report in reports:
        _confirm_growth_alone(report)
    checkpoint(sorted(reports, key=lambda done: done["case"]["number"]))


def _confirm_growth_alone(report: dict) -> None:
    """Keep only the growth findings that hold when timed alone; a case left
    with no static miss also loses its default-check verdict."""
    settled = (_settled_alone(finding) for finding in report["findings"])
    report["findings"] = [finding for finding in settled if finding is not None]
    if not any(finding.kind.startswith("static_") for finding in report["findings"]):
        report.pop("verdict_after_sweep", None)


def _settled_alone(finding: Finding) -> Finding | None:
    """A finding made under load, timed again alone (see Finding.retime and
    Finding.recheck); None when the load alone made it."""
    if finding.recheck is not None:
        return _rechecked_alone(finding)
    return _retimed_alone(finding)


def _rechecked_alone(finding: Finding) -> Finding | None:
    """A rewrite's missing answers run again with the pool closed: a
    disagreement only if, alone, it still gives none, gives another answer,
    or is really slower than the original (see _alone_difference)."""
    original, rewrite, texts = finding.recheck
    with Matcher() as matcher:
        for text in texts:
            difference = _alone_difference(original, rewrite, finding.case.flags, finding.case.mode,
                                           text, matcher)
            if difference:
                return dataclasses.replace(finding, detail=f"rewrite {rewrite!r} on {text!r}: {difference}",
                                           recheck=None)
    return None


def _retimed_alone(finding: Finding) -> Finding | None:
    """A growth finding timed again with the pool closed, best of QUIET_RUNS
    at each length; None when the growth was the load of the other workers.

    Eight workers timing at once can make a linear match look quadratic: one
    measured x3.7 that a quiet machine timed at x2.1.
    """
    if finding.retime is None:
        return finding
    pattern, shape, prefix = finding.retime
    growth = superlinear_growth(pattern, finding.case.flags, finding.case.mode, shape, QUIET_RUNS)
    if growth is None:
        return None
    return dataclasses.replace(finding, detail=prefix + growth, retime=None)


def summarise(reports: list[dict], command: str, seconds: float, planned: int) -> dict:
    """Counts and counterexamples; a growth finding counts only once timed again alone."""
    every = [finding for report in reports for finding in report["findings"]]
    findings = [finding for finding in every if finding.retime is None and finding.recheck is None]
    by_kind = Counter(finding.kind for finding in findings)
    fixes = [report["fix"] for report in reports if report["fix"]]
    checked = [fix for fix in fixes if fix["verified"]]
    counts = {
        "patterns": len(reports),
        "verdicts": dict(Counter(report["verdict"] for report in reports)),
        "budget_stops": sum(report["budget_stop"] for report in reports),
        "safe_patterns_attacked": sum(report["attacks"] > 0 for report in reports),
        "generic_attacks_run": sum(report["attacks"] for report in reports),
        "fixes_suggested": sum(fix["suggested"] for fix in fixes),
        "fixes_checked": len(checked),
        "fix_strings_compared": sum(fix["compared"] for fix in checked),
        "fix_strings_undecided": sum(fix["undecided"] for fix in checked),
        # what the default check, with its sweep, says of each static miss
        "static_misses_after_sweep": dict(Counter(report["verdict_after_sweep"] for report in reports
                                                  if "verdict_after_sweep" in report)),
        **{kind: by_kind[kind] for kind in FINDING_KINDS},
        "growth_awaiting_quiet_retiming": len(every) - len(findings),
    }
    counts["false_fix"] = counts["false_fix_disagrees"] + counts["false_fix_slow"]
    examples = {kind: [_example(finding) for finding in findings if finding.kind == kind][:EXAMPLES_PER_KIND]
                for kind in FINDING_KINDS if by_kind[kind]}
    return {"command": command,
            "python": platform.python_version(), "seconds": round(seconds, 1),
            "complete": len(reports) == planned, "counts": counts, "counterexamples": examples}


def _example(finding: Finding) -> dict:
    return {**dataclasses.asdict(finding.case), "detail": finding.detail}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="python3 -m bench.fuzz", description=__doc__.split("\n")[0])
    parser.add_argument("--patterns", type=int, default=5_000)
    parser.add_argument("--seed", type=int, default=FUZZ_SEED)
    parser.add_argument("--workers", type=int, default=os.cpu_count() or 1)
    parser.add_argument("--sample", type=int, default=FRESH_SAMPLE,
                        help="fresh strings per verified fix (default %(default)s)")
    parser.add_argument("--no-fixes", action="store_true",
                        help="skip the fix checks: verdicts and the attacks on SAFE only")
    parser.add_argument("--out", type=Path, default=Path(__file__).with_name("fuzz.json"))
    args = parser.parse_args(argv)
    start = time.perf_counter()
    cases = generate_cases(args.seed, args.patterns)
    command = (f"python3 -m bench.fuzz --patterns {args.patterns} --seed {args.seed} "
               f"--workers {args.workers} --sample {args.sample}"
               + (" --no-fixes" if args.no_fixes else ""))
    summaries = []

    def checkpoint(reports: list[dict]) -> None:
        summary = summarise(reports, command, time.perf_counter() - start, len(cases))
        args.out.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        summaries.append(summary)

    run(cases, args.workers, args.sample, not args.no_fixes, checkpoint)
    final = summaries[-1]
    print(json.dumps(final["counts"], indent=2))
    broken = sum(final["counts"][kind] for kind in FINDING_KINDS if kind not in STATIC_ONLY_KINDS)
    return 1 if broken else 0


if __name__ == "__main__":
    sys.exit(main())
