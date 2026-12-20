"""Mutation testing: would the fast suite notice if hangproof's code were wrong?

Each mutant is hangproof with one small, deliberate bug, made on CPython's
own syntax tree (ast) so it always parses: a comparison flipped (< to <=,
== to !=, in to not in), an integer constant moved by one, "and" swapped
with "or", a condition negated, a return value replaced by None, or a
statement inside a function dropped. A seeded sample of every such site in
hangproof/*.py and hangproof/fix/**/*.py is tested against the fast part of
the suite (FAST_MODULES without SLOW_TESTS and LOAD_SENSITIVE_TESTS), each
mutant in its own copy of the checkout, several at once. A mutant is killed when any test fails or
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
import unittest
from collections import Counter
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TARGETS = ("hangproof/*.py", "hangproof/fix/**/*.py")
MUTATION_SEED = 20261219

# The tests that exercise the analysis, the proof, the fixer, the scanner, the
# scan --diff rewriter and the command line, and finish in seconds.
FAST_MODULES = ("tests.test_model", "tests.test_engine", "tests.test_fix", "tests.test_prove",
                "tests.test_scan", "tests.test_diff", "tests.test_cli")
# Left out because each takes a second or more (measured on 2 vCPU,
# 2026-12-19): most time CPython's re on a real hang or wait out a deadline.
# The analysis and the fixer they reach are covered by the fast tests of the
# same modules.
SLOW_TESTS = (
    "tests.test_engine.BenchRegressionTest",             # 14 advisory hangs, 0.6-19.5 s each
    "tests.test_engine.DeterminismTest.test_heaviest",   # 3.3 s
    "tests.test_engine.DeterminismTest.test_running_out_of_work",   # 1.4 s
    "tests.test_engine.SearchLeadTest.test_quadratic_lead_attack_really_grows",   # 1.1 s
    "tests.test_engine.ExponentialTest.test_exponential_pump_hangs_the_real_matcher",   # 0.7 s
    "tests.test_cli.CommandLineVerdictTest.test_the_cloudflare_demo",   # two tests, 4.7 s each
    "tests.test_cli.CommandLineVerdictTest.test_a_nested_quantifier_hang_is_measured",   # 0.8 s
    "tests.test_cli.CommandLineUsageTest.test_wrong_calls",   # 1.2 s, argument errors only
    "tests.test_fix.TimeBoundTest",   # 3 tests, 2-11.6 s each: the fixer's deadlines
    "tests.test_engine.AttackShapeAndWorkLimitTest",   # times real hangs in-process, one ran past 100 s
    # Measured 2026-12-20 on 2 vCPU, all over a second; without them the fast
    # part runs in about 16 s instead of 109 s.
    "tests.test_fix.SuggestTest.test_known_hangs_get_a_verified_fast_rewrite",   # 29.0 s
    "tests.test_engine.LookaheadAndCycleChoiceTest.test_an_unreachable_cycle",   # 22.6 s
    "tests.test_fix.SuggestTest.test_too_slow_an_original",   # 7.2 s
    "tests.test_fix.FlagshipTest.test_cloudflare_2019",   # 4.9 s
    "tests.test_engine.FiniteBlowupTest.test_russ_cox_pattern_is_proven",   # 4.3 s
    "tests.test_diff.DiffCommandTest.test_the_diff_applies",   # 4.3 s
    "tests.test_engine.BranchPriorityAndReachTest.test_a_later_branch",   # 4.1 s
    "tests.test_engine.BranchPriorityAndReachTest.test_an_alternative_that_matches",   # 4.1 s
    "tests.test_fix.CallShapeTest.test_an_anchored_collapse",   # 2.6 s
    "tests.test_fix.FixedInputFixTest.test_a_finite_pump_gets_a_fix",   # 2.4 s
    "tests.test_engine.LookaroundEvaluationTest.test_cloudflare_rewrite_keeps",   # 1.9 s
    "tests.test_engine.BranchPriorityAndReachTest.test_an_atomic_loop_that_reads",   # 1.5 s
    "tests.test_engine.LookaheadAndCycleChoiceTest.test_a_lookahead_loop_rereads",   # 1.5 s
    "tests.test_fix.SuggestTest.test_a_tested_not_proven_rewrite",   # 1.4 s
    "tests.test_engine.LookaheadAndCycleChoiceTest.test_a_lookahead_inside_an_atomic",   # 1.1 s
)
# Left out because they load the machine themselves to test that the answer
# does not depend on load; with every copy of the suite running at once they
# failed (2026-12-20, 8 copies on 8 vCPU), which would kill mutants by noise.
LOAD_SENSITIVE_TESTS = (
    "tests.test_fix.MachineIndependenceTest",
)
# A mutant can make a loop run for ever; it is stopped at this many times the
# unmutated suite's time (with a floor for a slow start), and counts as killed.
TIME_LIMIT_FACTOR = 3.0
TIME_LIMIT_FLOOR_S = 30.0
CHECKPOINT_EVERY = 10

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
    """Every test in FAST_MODULES whose id does not start with an entry of
    SLOW_TESTS or LOAD_SENSITIVE_TESTS."""
    left_out = SLOW_TESTS + LOAD_SENSITIVE_TESTS
    suite = unittest.TestLoader().loadTestsFromNames(FAST_MODULES)
    return [test.id() for test in _flatten(suite) if not test.id().startswith(left_out)]


def _flatten(suite):
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from _flatten(item)
        else:
            yield item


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
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONHASHSEED": "0"}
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


def sample_mutants(count: int, seed: int, root: Path = ROOT) -> tuple[list[Mutant], Counter]:
    """count mutants drawn uniformly from all possible ones, and how many are possible per file."""
    everything = [mutant for path in target_files(root) for mutant in mutants_of(path, root)]
    chosen = random.Random(seed).sample(everything, min(count, len(everything)))
    return sorted(chosen, key=lambda m: (m.path, m.line, m.node, m.variant)), Counter(m.path for m in everything)


@dataclass(frozen=True)
class Baseline:
    """The unmutated checkout: which fast tests already fail, and how long the rest take."""

    failing: tuple[str, ...]
    seconds: float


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
        test_ids = [test for test in test_ids if not test.startswith(baseline.failing)]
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
    of all copies at once would kill mutants by noise, so then no mutant is
    run at all.
    """
    copies = [free.get() for _ in range(workers)]
    alone = run_tests(copies[0], test_ids, 10 * TIME_LIMIT_FLOOR_S, fail_fast=False)
    failing = alone.failures if alone.status != "survived" else ()
    passing = [test for test in test_ids if not test.startswith(failing)]
    with ThreadPoolExecutor(workers) as pool:
        loaded = list(pool.map(lambda copy: run_tests(copy, passing, 10 * TIME_LIMIT_FLOOR_S), copies))
    for copy in copies:
        free.put(copy)
    flaky = [outcome for outcome in loaded if outcome.status != "survived"]
    if flaky:
        what = ", ".join(flaky[0].failures) or f"no answer within {flaky[0].seconds:g} s"
        raise SystemExit(f"the unmutated fast suite fails under load ({what}); "
                         "mutants would be killed by noise, so none were run")
    return Baseline(failing, max(outcome.seconds for outcome in loaded))


def summarise(mutants: list[Mutant], outcomes: list[Outcome | None], sites: Counter, test_ids: list[str],
              baseline: Baseline, arguments: dict, seconds: float) -> dict:
    rows = [(mutant, outcome) for mutant, outcome in zip(mutants, outcomes) if outcome is not None]
    used = [test for test in test_ids if not test.startswith(baseline.failing)]
    return {
        "command": "python3 -m bench.mutation " + " ".join(f"--{k} {v}" for k, v in arguments.items()),
        "python": platform.python_version(),
        "seconds": round(seconds, 1),
        "complete": len(rows) == len(mutants),
        "tests": {"modules": list(FAST_MODULES), "excluded_as_slow": list(SLOW_TESTS),
                  "excluded_as_load_sensitive": list(LOAD_SENSITIVE_TESTS),
                  "failing_unmutated": list(baseline.failing), "count": len(used),
                  "unmutated_seconds": round(baseline.seconds, 1)},
        "possible_mutants": sum(sites.values()),
        **_tally(outcome for _, outcome in rows),
        "by_module": {path: {"possible": sites[path], **_tally(o for m, o in rows if m.path == path)}
                      for path in sorted(sites)},
        "by_operator": {op: _tally(o for m, o in rows if m.operator == op)
                        for op in sorted({m.operator for m in mutants})},
        "survivors": [_survivor(mutant) for mutant, outcome in rows if outcome.status == "survived"],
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
    line = (ROOT / mutant.path).read_text(encoding="utf-8").splitlines()[mutant.line - 1]
    return {"where": f"{mutant.path}:{mutant.line}", "operator": mutant.operator,
            "change": mutant.change, "code": line.strip()}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="python3 -m bench.mutation", description=__doc__.split("\n")[0])
    parser.add_argument("--mutants", type=int, default=300)
    parser.add_argument("--seed", type=int, default=MUTATION_SEED)
    parser.add_argument("--workers", type=int, default=os.cpu_count() or 1)
    parser.add_argument("--out", type=Path, default=Path(__file__).with_name("mutation.json"))
    args = parser.parse_args(argv)
    start = time.perf_counter()
    mutants, sites = sample_mutants(args.mutants, args.seed)
    test_ids = fast_test_ids()
    arguments = {"mutants": args.mutants, "seed": args.seed, "workers": args.workers}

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
