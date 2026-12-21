"""Mutation testing: would the fast suite notice if hangproof's code were wrong?

Each mutant is hangproof with one small, deliberate bug, made on CPython's
own syntax tree (ast) so it always parses: a comparison flipped (< to <=,
== to !=, in to not in), an integer constant moved by one, "and" swapped
with "or", a condition negated, a return value replaced by None, or a
statement inside a function dropped. A seeded sample of every such site in
hangproof/*.py and hangproof/fix/**/*.py is tested against the fast part of
the suite (the quick tier, tests/quick.py), each mutant in its own copy of
the checkout, several at once. A mutant is killed when any test fails or
the run passes its time limit; one that survives is a bug the suite would
not catch, or a change that means the same (an equivalent mutant), and is
listed with its file, line and change so that a reader can tell which.

    python3 -m bench.mutation [--mutants 300] [--seed 20261219] [--workers 8]

writes bench/mutation.json. The source files in the checkout are never
touched: every mutant is written into a temporary copy.
"""
from __future__ import annotations

import argparse
import ast
import json
import os
import platform
import queue
import random
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from tests.quick import SLOW, quick_tests

ROOT = Path(__file__).resolve().parent.parent
TARGETS = ("hangproof/*.py", "hangproof/fix/**/*.py")
MUTATION_SEED = 20261219

# A mutant can make a loop run for ever; it is stopped at this many times the
# unmutated suite's time (with a floor for a slow start), and counts as killed.
TIME_LIMIT_FACTOR = 3.0
TIME_LIMIT_FLOOR_S = 30.0

# Surviving mutants that no input can tell apart from the original, each with
# the argument. Keyed by (file, enclosing function, the original line as
# written, the change), so an entry follows its line when code above it moves,
# and lapses when the line itself changes.
EQUIVALENT: dict[tuple[str, str, str, str], str] = {
    ("hangproof/fix/writer.py", "write_pattern", "alternatives = items[0][1][1]", "0 -> -1"):
        "guarded by len(items) == 1: items[-1] is items[0]",
    ("hangproof/fix/writer.py", "_is_atom", "op, av = body[0]", "0 -> -1"):
        "guarded by len(body) != 1 returning first: body[-1] is body[0]",
    ("hangproof/fix/rules/collapse.py", "_alternatives_text",
     'return write_sequence(alternatives[0], self._names) or "(empty)"', "0 -> -1"):
        "reached only when len(alternatives) <= 1, where alternatives[-1] is alternatives[0]",
    ("hangproof/fix/rules/collapse.py", "_covers_its_rounds", "return False",
     "return False -> return None"):
        "its one caller tests 'if not self._covers_its_rounds(...)': None and False are both false",
    ("hangproof/fix/rules/possessive.py", "_nothing_follows_from_its_class", "return False",
     "return False -> return None"):
        "its one caller is an if: None and False are both false",
    ("hangproof/syntax.py", "_lowering_classes", "@lru_cache(maxsize=1)", "1 -> 0"):
        "maxsize=0 turns the cache off: the same table is rebuilt on every call, only slower",
    ("hangproof/fix/rules/collapse.py", "_collapse_node", "return alternatives[0]", "0 -> -1"):
        "guarded by len(alternatives) == 1: alternatives[-1] is alternatives[0]",
    ("hangproof/fix/rules/collapse.py", "_hoist",
     "hoisted = [body[0], (C.MAX_REPEAT, (low, high, body[1:]))]", "0 -> -1"):
        "an earlier return leaves only bodies with body[0] == body[-1], so the two are equal",
    ("hangproof/fix/rules/collapse.py", "_is_repeatable_group", "return False",
     "return False -> return None"):
        "its one caller is an elif: None and False are both false",
    ("hangproof/fix/rules/alternation.py", "_unwrapped", "return body[0][1][0], body[0][1][3]",
     "0 -> -1"):
        "guarded by len(body) == 1: body[-1] is body[0]",
    ("hangproof/syntax.py", "sequence", "return parts[0] if len(parts) == 1 else Seq(parts)",
     "0 -> -1"):
        "guarded by len(parts) == 1: parts[-1] is parts[0]",
    ("hangproof/generate.py", "sample", "if len(found) >= count:", ">= -> >"):
        "one more string may be added, but the result is list(found)[:count] and a dict keeps "
        "insertion order, so the strings returned are the same",
    ("hangproof/api.py", "_danger",
     "growth = math.inf if steepest.kind == EXPONENTIAL else float(steepest.degree or 0)", "0 -> -1"):
        "only a fixed-input pump has no degree; ranked at -1 instead of 0 it still falls below "
        "every polynomial pump (degree 1 and up) and ties only with another fixed input",
    ("hangproof/ambiguity.py", "_ordered_pairs", "if component[0] in loop_of:", "0 -> -1"):
        "the components are _loops' strongly connected components: every member of a loop "
        "component is in loop_of and no member of another is, so [0] and [-1] agree",
    ("hangproof/attacks.py", "_growth_past_a_constant", "if large <= small or larger <= large:",
     "<= -> <"):
        "for the first comparison: run counts never fall, so large == small with larger > large "
        "would need work flat from 32 to 64 pumps that then grows, which a pump never shows; "
        "the second comparison's mutant raises on log2(0) and is killed",
    ("hangproof/prove.py", "time", "return self.run(pattern, flags, method, [text], timeout_s)[0]",
     "0 -> -1"):
        "run() returns one MatchRun per text unless stop_at_timeout or a deadline cuts the list "
        "short; time() passes one text and neither, so the list has one item and [-1] is [0]",
    ("hangproof/prove.py", "_timed",
     "run = child.run(pattern, flags, mode, [text], max(wall, 0.0), cpu_limit_s=cpu_limit_s)[0]",
     "0 -> -1"):
        "one text and neither stop_at_timeout nor a deadline: run() returns exactly one MatchRun",
    ("hangproof/sre_tree.py", "with_children", "return (op, kids[0])", "0 -> -1"):
        "children() gives an atomic group exactly one child sequence, so kids has one item",
    ("hangproof/sre_tree.py", "_charset", "@lru_cache(maxsize=4096)", "4096 -> 4097"):
        "a cache one entry larger returns the same CharSets, only evicting later",
    ("hangproof/syntax.py", "sample_points", "members.update(range(item[1], item[2] + 1))", "1 -> 0"):
        "members is read only as members | ends, and ends already holds the range's upper end, "
        "so leaving it out of members changes no point (the item[1] -> item[0] mutant of this "
        "line raises a TypeError and is killed)",
    ("hangproof/alphabet.py", "_readability", "rank = 2", "2 -> 1"):
        "the rank is only a sort key with the code point second; ranked 1, capitals tie with "
        "digits, and every digit (48-57) sorts before every capital (65-90) either way",
    ("hangproof/sweep.py", "_pump_of",
     "degree = max(1, round(math.log2(steepest))) if steepest > 1 else 1", "> -> >="):
        "at steepest == 1, max(1, round(log2(1))) is 1, the else value",
    ("hangproof/sweep.py", "_pump_of",
     "degree = max(1, round(math.log2(steepest))) if steepest > 1 else 1", "1 -> 0"):
        "the threshold moved to 0: for 0 < steepest <= 1, max(1, round(log2(steepest))) is 1, the "
        "else value (the max and else mutants with this change are killed by "
        "test_slow_growth_reads_as_degree_one)",
    ("hangproof/sweep.py", "_pump_of",
     "degree = max(1, round(math.log2(steepest))) if steepest > 1 else 1", "1 -> 2"):
        "the threshold moved to 2: for 1 < steepest <= 2, round(log2(steepest)) is 0 or 1, so the "
        "degree is 1, the else value (the max and else mutants with this change are killed by "
        "test_slow_growth_reads_as_degree_one)",
    ("hangproof/sre_tree.py", "_charset", "@lru_cache(maxsize=4096)", "4096 -> 4095"):
        "a cache one entry smaller returns the same CharSets, only evicting sooner",
    ("hangproof/fix/rules/collapse.py", "_covers_its_rounds",
     "return self._sets.chars(*other, flags) <= self._sets.chars(*run[1][2][0], flags)", "0 -> -1"):
        "run comes from _run_in, which requires is_single_character(av[2]): the body has one "
        "item, so [-1] is [0]",
    ("hangproof/fix/rules/search_start.py", "_short_rounds",
     "while len(body) == 1 and body[0][0] is C.SUBPATTERN and not body[0][1][1] and not "
     "body[0][1][2]:", "0 -> -1"):
        "the condition starts with len(body) == 1 and stops there when it is false, so body[-1] "
        "is body[0] (the body[0][-1] variant is killed by "
        "test_the_rounds_of_a_body_in_a_capturing_group_are_guarded)",
    ("hangproof/fix/rules/search_start.py", "_short_rounds", "parts.append((av[2][0], av[0], av[1]))",
     "0 -> -1"):
        "the line before checks is_single_character(av[2]), so av[2] has one item and "
        "av[2][-1] is av[2][0] (the av[-1] variant is killed by "
        "test_the_rounds_of_a_body_in_a_capturing_group_are_guarded)",
}
# why.py's flag table: each of these changes only adds bit 1 to one flag's mask.
_WHY_FLAG_LINE = '_FLAG_NAMES = (("IGNORECASE", 2), ("LOCALE", 4), ("MULTILINE", 8), ("DOTALL", 16),'
EQUIVALENT.update({
    ("hangproof/why.py", "", _WHY_FLAG_LINE, change):
        "bit 1 is re.TEMPLATE, under which CPython refuses every repeat, so no pattern with it has "
        "a pump to explain; no other flag of a str pattern (UNICODE 32, VERBOSE 64, DEBUG 128, "
        "ASCII 256) shares a bit with the new mask"
    for change in ("2 -> 3", "4 -> 5", "8 -> 9", "16 -> 17")})
CHECKPOINT_EVERY = 10
# Set in every test run of a copy, whose sources ast.unparse has rewritten:
# a test of the original source text (the EQUIVALENT table's) skips there.
MUTATION_COPY_ENV = "HANGPROOF_MUTATION_COPY"
# Rounds of the loaded baseline that may each leave out the tests that failed in it.
UNSTABLE_ROUNDS = 3

_FLIPPED = {ast.Lt: ast.LtE, ast.LtE: ast.Lt, ast.Gt: ast.GtE, ast.GtE: ast.Gt,
            ast.Eq: ast.NotEq, ast.NotEq: ast.Eq, ast.In: ast.NotIn, ast.NotIn: ast.In,
            ast.Is: ast.IsNot, ast.IsNot: ast.Is}
_SYMBOLS = {ast.Lt: "<", ast.LtE: "<=", ast.Gt: ">", ast.GtE: ">=", ast.Eq: "==", ast.NotEq: "!=",
            ast.In: "in", ast.NotIn: "not in", ast.Is: "is", ast.IsNot: "is not"}
_DROPPABLE = (ast.Assign, ast.AugAssign, ast.AnnAssign, ast.Expr, ast.Raise, ast.Delete,
              ast.Continue, ast.Break)


@dataclass(frozen=True)
class Mutant:
    """One change at one site. node is the site's index in ast.walk order and
    variant the change's index among that site's changes: both are the same
    on every parse of the same file, so a Mutant can be re-applied anywhere."""

    path: str
    node: int
    variant: int
    line: int
    operator: str
    change: str


@dataclass(frozen=True)
class _Change:
    operator: str
    text: str
    apply: Callable[[], None]    # mutates the parsed tree in place


# --- finding the sites -----------------------------------------------------------

def _changes(node: ast.AST, owners: dict) -> list[_Change]:
    """Every mutation this node offers. owners maps a statement's id to the
    list that holds it, which is what dropping it needs."""
    changes: list[_Change] = []
    if isinstance(node, ast.Compare):
        for slot, op in enumerate(node.ops):
            changes.append(_Change("comparison", f"{_SYMBOLS[type(op)]} -> {_SYMBOLS[_FLIPPED[type(op)]]}",
                                   _flip_comparison(node, slot)))
    elif isinstance(node, ast.Constant) and type(node.value) is int:
        for delta in (1, -1):
            changes.append(_Change("constant", f"{node.value} -> {node.value + delta}",
                                   _shift_constant(node, delta)))
    elif isinstance(node, ast.BoolOp):
        current, other = ("and", "or") if isinstance(node.op, ast.And) else ("or", "and")
        changes.append(_Change("boolean", f"{current} -> {other}", _swap_boolean(node)))
    elif isinstance(node, (ast.If, ast.While, ast.IfExp)):
        changes.append(_Change("negate", f"condition {_short(node.test)} -> not (...)",
                               _negate_test(node)))
    elif isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        changes.append(_Change("negate", f"{_short(node)} -> {_short(node.operand)}",
                               _drop_not(node)))
    if isinstance(node, ast.Return) and node.value is not None and not _is_none(node.value):
        changes.append(_Change("return", f"return {_short(node.value)} -> return None",
                               _return_none(node)))
    if id(node) in owners and isinstance(node, _DROPPABLE) and not _is_docstring(node):
        changes.append(_Change("drop", f"drop: {_short(node)}", _drop_statement(node, owners)))
    return changes


def _flip_comparison(node: ast.Compare, slot: int):
    def apply():
        node.ops[slot] = _FLIPPED[type(node.ops[slot])]()
    return apply


def _shift_constant(node: ast.Constant, delta: int):
    def apply():
        node.value += delta
    return apply


def _swap_boolean(node: ast.BoolOp):
    def apply():
        node.op = ast.Or() if isinstance(node.op, ast.And) else ast.And()
    return apply


def _negate_test(node):
    def apply():
        node.test = ast.UnaryOp(ast.Not(), node.test)
    return apply


def _drop_not(node: ast.UnaryOp):
    # "not not x" is bool(x): the opposite of the original, without needing
    # the parent node to splice the operand in.
    def apply():
        node.operand = ast.UnaryOp(ast.Not(), node.operand)
    return apply


def _return_none(node: ast.Return):
    def apply():
        node.value = ast.Constant(None)
    return apply


def _drop_statement(node: ast.stmt, owners: dict):
    def apply():
        body = owners[id(node)]
        body[next(i for i, statement in enumerate(body) if statement is node)] = ast.Pass()
    return apply


def _function_statements(tree: ast.AST) -> dict:
    """id of each statement inside a function -> the list that holds it.

    Dropping a module-level statement mostly breaks the import, which every
    test notices at once; such mutants would only inflate the score.
    """
    owners = {}
    for function in ast.walk(tree):
        if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for node in ast.walk(function):
            for field in ("body", "orelse", "finalbody"):
                statements = getattr(node, field, None)
                if isinstance(statements, list):
                    owners.update({id(statement): statements for statement in statements})
    return owners


def _is_none(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and node.value is None


def _is_docstring(node: ast.AST) -> bool:
    return (isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str))


def _short(node: ast.AST, width: int = 60) -> str:
    text = " ".join(ast.unparse(node).split())
    return text if len(text) <= width else text[:width - 3] + "..."


def target_files(root: Path = ROOT) -> list[Path]:
    return sorted({path for pattern in TARGETS for path in root.glob(pattern)})


def _sites(source: str) -> tuple[ast.Module, list[tuple[ast.AST, list[_Change]]]]:
    tree = ast.parse(source)
    owners = _function_statements(tree)
    return tree, [(node, _changes(node, owners)) for node in ast.walk(tree)]


def mutants_of(path: Path, root: Path = ROOT) -> list[Mutant]:
    """Every mutant of one file, in a fixed order."""
    _, sites = _sites(path.read_text(encoding="utf-8"))
    relative = path.relative_to(root).as_posix()
    return [Mutant(relative, index, variant, node.lineno, change.operator, change.text)
            for index, (node, changes) in enumerate(sites)
            for variant, change in enumerate(changes)]


def mutated_source(source: str, mutant: Mutant) -> str:
    """source with the one change the mutant names, written back as Python."""
    tree, sites = _sites(source)
    _, changes = sites[mutant.node]
    changes[mutant.variant].apply()
    return ast.unparse(ast.fix_missing_locations(tree))


# --- running the suite against a mutant --------------------------------------

def fast_test_ids() -> list[str]:
    """The quick tier's tests (tests/quick.py): the same tests a developer
    runs on every edit, so the score says how much of a break those catch."""
    return [test.id() for test in quick_tests()]


@dataclass(frozen=True)
class Outcome:
    status: str                   # "killed", "survived" or "timeout" (a timeout is killed too)
    seconds: float
    failures: tuple[str, ...]     # ids of the failing tests (with -f, only the first)


def run_tests(workspace: Path, test_ids: list[str], limit_s: float, fail_fast: bool = True) -> Outcome:
    """The fast tests in workspace, by default stopping at the first failure.

    PYTHONDONTWRITEBYTECODE matters: a mutant often has the same size as
    the original and is written in the same second, so a cached .pyc of the
    original would look valid and the mutant would never run.
    """
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONHASHSEED": "0",
           MUTATION_COPY_ENV: "1"}
    start = time.perf_counter()
    # A session of its own, so that a timeout kills the matcher processes the
    # tests started, not only the test runner.
    options = ["-f"] if fail_fast else []
    process = subprocess.Popen([sys.executable, "-m", "unittest", *options, *test_ids], cwd=workspace,
                               env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               start_new_session=True)
    try:
        output, _ = process.communicate(timeout=limit_s)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        process.communicate()
        return Outcome("timeout", limit_s, ())
    seconds = time.perf_counter() - start
    if process.returncode == 0:
        return Outcome("survived", seconds, ())
    return Outcome("killed", seconds, _failures(output.decode("utf-8", "replace")))


# unittest's report line for a failure, e.g. "FAIL: test_x (tests.test_m.Case.test_x)";
# for a broken setUpClass the id in brackets is the class's.
_FAILURE_LINE = re.compile(r"^(?:FAIL|ERROR): \S+ \(([\w.]+)\)", re.MULTILINE)


def _failures(output: str) -> tuple[str, ...]:
    """The failing test ids, or the last line of output when none could be read
    (an import error, for instance)."""
    found = tuple(dict.fromkeys(_FAILURE_LINE.findall(output)))
    if found:
        return found
    lines = output.strip().splitlines()
    return (lines[-1],) if lines else ("no output",)


def _copy_checkout(root: Path, destination: Path) -> Path:
    """A copy of the checkout whose target files are already written by
    ast.unparse, as every mutant is. The unmutated baseline then runs exactly
    the code each mutant differs from by one change: a test that depended on
    a comment or the layout would otherwise kill every mutant of its file."""
    shutil.copytree(root, destination, ignore=shutil.ignore_patterns(
        ".git", "__pycache__", "*.pyc", "_work", "node_modules", ".venv"))
    for path in target_files(destination):
        path.write_text(ast.unparse(ast.parse(path.read_text(encoding="utf-8"))), encoding="utf-8")
    return destination


def try_mutant(mutant: Mutant, workspace: Path, test_ids: list[str], limit_s: float) -> Outcome:
    """Write the mutant into workspace, run the tests, and put the file back.

    The mutant is made from the checkout's own file, whose parse its node
    index refers to."""
    target = workspace / mutant.path
    unmutated = target.read_text(encoding="utf-8")
    target.write_text(mutated_source((ROOT / mutant.path).read_text(encoding="utf-8"), mutant),
                      encoding="utf-8")
    try:
        return run_tests(workspace, test_ids, limit_s)
    finally:
        target.write_text(unmutated, encoding="utf-8")


def sample_mutants(count: int, seed: int, root: Path = ROOT,
                   at: frozenset[str] = frozenset()) -> tuple[list[Mutant], Counter]:
    """count mutants drawn uniformly from all possible ones, and how many are
    possible per file. With at (FILE:LINE entries), every mutant of those
    lines instead: the quick way to see whether a new test kills a survivor."""
    everything = [mutant for path in target_files(root) for mutant in mutants_of(path, root)]
    if at:
        chosen = [mutant for mutant in everything if f"{mutant.path}:{mutant.line}" in at]
    else:
        chosen = random.Random(seed).sample(everything, min(count, len(everything)))
    return sorted(chosen, key=lambda m: (m.path, m.line, m.node, m.variant)), Counter(m.path for m in everything)


@dataclass(frozen=True)
class Baseline:
    """The unmutated checkout: which fast tests already fail, and how long the rest take."""

    failing: tuple[str, ...]
    seconds: float
    # Tests that pass alone but failed while every copy ran at once: left out,
    # so that load cannot kill mutants, and listed.
    unstable: tuple[str, ...] = ()


def run(mutants: list[Mutant], workers: int, test_ids: list[str],
        checkpoint: Callable[[list, Baseline], None]) -> None:
    """Each mutant against the tests that pass unmutated, workers at a time,
    each worker in its own copy of the checkout.

    checkpoint(outcomes, baseline) gets the outcomes so far (None for a
    mutant not yet run) every CHECKPOINT_EVERY mutants and at the end, so a
    run stopped from outside still leaves its results behind.
    """
    with tempfile.TemporaryDirectory(prefix="hangproof-mutants-") as scratch:
        free: queue.Queue = queue.Queue()
        for number in range(workers):
            free.put(_copy_checkout(ROOT, Path(scratch) / f"copy{number}"))
        baseline = _baseline(free, workers, test_ids)
        test_ids = [test for test in test_ids
                    if not test.startswith(baseline.failing + baseline.unstable)]
        limit_s = max(TIME_LIMIT_FACTOR * baseline.seconds, TIME_LIMIT_FLOOR_S)
        outcomes: list[Outcome | None] = [None] * len(mutants)
        finished = threading.Lock()

        def one(index: int) -> None:
            workspace = free.get()
            try:
                outcome = try_mutant(mutants[index], workspace, test_ids, limit_s)
            finally:
                free.put(workspace)
            with finished:
                outcomes[index] = outcome
                done = sum(result is not None for result in outcomes)
                # The last checkpoint, with every outcome, comes after the pool.
                if done % CHECKPOINT_EVERY == 0 and done < len(mutants):
                    print(f"mutation: {done}/{len(mutants)}", file=sys.stderr, flush=True)
                    checkpoint(outcomes, baseline)

        with ThreadPoolExecutor(workers) as pool:
            list(pool.map(one, range(len(mutants))))
        checkpoint(outcomes, baseline)


def _baseline(free: queue.Queue, workers: int, test_ids: list[str]) -> Baseline:
    """Find the tests that fail without any mutant, then time the rest in
    every copy at once; the slowest copy sets the per-mutant time limit.

    A test that fails on the unmutated code would "kill" every mutant, so it
    is left out and listed. A test that passes alone but fails under the load
    of all copies at once would kill mutants by noise: it is left out and
    listed too, up to UNSTABLE_ROUNDS rounds; if the loaded run still fails
    after that, or times out, no mutant is run at all.
    """
    copies = [free.get() for _ in range(workers)]
    alone = run_tests(copies[0], test_ids, 10 * TIME_LIMIT_FLOOR_S, fail_fast=False)
    failing = alone.failures if alone.status != "survived" else ()
    unstable: tuple[str, ...] = ()
    for _ in range(UNSTABLE_ROUNDS):
        passing = [test for test in test_ids if not test.startswith(failing + unstable)]
        with ThreadPoolExecutor(workers) as pool:
            loaded = list(pool.map(lambda copy: run_tests(copy, passing, 10 * TIME_LIMIT_FLOOR_S),
                                   copies))
        newly = tuple(dict.fromkeys(failure for outcome in loaded if outcome.status == "killed"
                                    for failure in outcome.failures))
        if all(outcome.status == "survived" for outcome in loaded):
            for copy in copies:
                free.put(copy)
            return Baseline(failing, max(outcome.seconds for outcome in loaded), unstable)
        if not newly:
            break
        unstable += newly
    raise SystemExit(f"the unmutated fast suite still fails under load after leaving out "
                     f"{len(unstable)} unstable tests; mutants would be killed by noise, so none were run")


def summarise(mutants: list[Mutant], outcomes: list[Outcome | None], sites: Counter, test_ids: list[str],
              baseline: Baseline, arguments: dict, seconds: float) -> dict:
    rows = [(mutant, outcome) for mutant, outcome in zip(mutants, outcomes) if outcome is not None]
    used = [test for test in test_ids if not test.startswith(baseline.failing + baseline.unstable)]
    return {
        "command": "python3 -m bench.mutation " + " ".join(f"--{k} {v}" for k, v in arguments.items()),
        "python": platform.python_version(),
        "seconds": round(seconds, 1),
        "complete": len(rows) == len(mutants),
        "tests": {"tier": "python3 -m unittest tests.quick", "left_out_as_slow": len(SLOW),
                  "failing_unmutated": list(baseline.failing),
                  "unstable_under_load": list(baseline.unstable), "count": len(used),
                  "unmutated_seconds": round(baseline.seconds, 1)},
        "possible_mutants": sum(sites.values()),
        **_tally(outcome for _, outcome in rows),
        **_score_without_equivalent(rows),
        "by_module": {path: {"possible": sites[path], **_tally(o for m, o in rows if m.path == path)}
                      for path in sorted(sites)},
        "by_operator": {op: _tally(o for m, o in rows if m.operator == op)
                        for op in sorted({m.operator for m in mutants})},
        "survivors": [_survivor(mutant) for mutant, outcome in rows
                      if outcome.status == "survived" and _equivalence(mutant) is None],
        "equivalent": [{**_survivor(mutant), "why": _equivalence(mutant)} for mutant, outcome in rows
                       if outcome.status == "survived" and _equivalence(mutant) is not None],
        "killed_by": [{"where": f"{m.path}:{m.line}", "change": m.change, "test": o.failures[0]}
                      for m, o in rows if o.status == "killed"],
    }


def _tally(outcomes) -> dict:
    counts = Counter(outcome.status for outcome in outcomes)
    total = sum(counts.values())
    killed = counts["killed"] + counts["timeout"]
    return {"mutants": total, "killed": killed, "survived": counts["survived"],
            "timeouts": counts["timeout"], "score": round(killed / total, 3) if total else None}


def _survivor(mutant: Mutant) -> dict:
    return {"where": f"{mutant.path}:{mutant.line}", "operator": mutant.operator,
            "change": mutant.change, "code": _code_line(mutant)}


def _code_line(mutant: Mutant) -> str:
    return (ROOT / mutant.path).read_text(encoding="utf-8").splitlines()[mutant.line - 1].strip()


def _equivalence(mutant: Mutant) -> str | None:
    """Why a mutant changes nothing any input could observe, if EQUIVALENT says so."""
    key = (mutant.path, _enclosing_function(mutant.path, mutant.line), _code_line(mutant),
           mutant.change)
    return EQUIVALENT.get(key)


def _enclosing_function(path: str, line: int) -> str:
    """The innermost function whose text, decorators included, holds line; "" at module level."""
    holding = [(last - first, name) for name, first, last in _function_spans(path)
               if first <= line <= last]
    return min(holding)[1] if holding else ""


@lru_cache(maxsize=None)
def _function_spans(path: str) -> tuple[tuple[str, int, int], ...]:
    """(name, first line, last line) of every function in the file, decorators included."""
    tree = ast.parse((ROOT / path).read_text(encoding="utf-8"))
    return tuple((node.name, min([node.lineno] + [d.lineno for d in node.decorator_list]),
                  node.end_lineno)
                 for node in ast.walk(tree) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)))


def _score_without_equivalent(rows) -> dict:
    """The score over the mutants that can be told apart from the original at all:
    a survivor listed in EQUIVALENT is not a bug the tests missed."""
    equivalent = sum(1 for mutant, outcome in rows
                     if outcome.status == "survived" and _equivalence(mutant) is not None)
    killed = sum(1 for _, outcome in rows if outcome.status in ("killed", "timeout"))
    distinguishable = len(rows) - equivalent
    return {"equivalent_survivors": equivalent,
            "score_without_equivalent": round(killed / distinguishable, 3) if distinguishable else None}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="python3 -m bench.mutation", description=__doc__.split("\n")[0])
    parser.add_argument("--mutants", type=int, default=300)
    parser.add_argument("--seed", type=int, default=MUTATION_SEED)
    parser.add_argument("--workers", type=int, default=os.cpu_count() or 1)
    parser.add_argument("--at", action="append", default=[], metavar="FILE:LINE",
                        help="test every mutant of this line instead of a sample (repeatable)")
    parser.add_argument("--out", type=Path, default=Path(__file__).with_name("mutation.json"))
    args = parser.parse_args(argv)
    start = time.perf_counter()
    mutants, sites = sample_mutants(args.mutants, args.seed, at=frozenset(args.at))
    test_ids = fast_test_ids()
    arguments = {"mutants": args.mutants, "seed": args.seed, "workers": args.workers}
    if args.at:
        arguments = {"at": " --at ".join(args.at), "workers": args.workers}

    def checkpoint(outcomes: list, baseline: Baseline) -> None:
        summary = summarise(mutants, outcomes, sites, test_ids, baseline, arguments,
                            time.perf_counter() - start)
        args.out.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        if summary["complete"]:
            print(json.dumps({key: summary[key] for key in ("mutants", "killed", "survived",
                                                              "timeouts", "score")}))

    run(mutants, args.workers, test_ids, checkpoint)
    return 0


if __name__ == "__main__":
    sys.exit(main())
