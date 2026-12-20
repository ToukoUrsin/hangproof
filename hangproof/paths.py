"""The empty paths between two positions of the automaton: parse counts and gates.

What it computes: for two positions of the automaton of nfa.py, every way
the matcher can get from one to the other without consuming a character,
summarised as a set of (assertions crossed, number of parses). See
docs/DESIGN.md, "nfa.py and paths.py: the automaton".

Between consuming one character and the next, the matcher can take several
paths that consume nothing: through empty alternatives, skipped optionals and
zero-width assertions. Two facts about them decide backtracking, and Paths
keeps both:

* how many parses there are, capped at 2, because ambiguity only needs "one"
  or "several". This is what keeps (a|a)* visible after CPython's parser has
  turned it into (a(?:|))*: the two parses then live only in empty paths;
* which assertions each parse crosses (its gates), so that a simulation on a
  concrete string can evaluate them exactly instead of assuming they pass.

Algorithm, in plain words: paths in sequence multiply their counts and join
their gates (then); paths side by side add their counts (plus); both cap at
2, and past MAX_GATE_SETS sets of gates the rest fold into one unknown gate
that simulation lets pass, an over-approximation. This is the project's own
bookkeeping on top of the Glushkov construction; the idea that a position
automaton must keep edge multiplicities to show ambiguity is standard in the
ambiguity literature cited in ambiguity.py.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from functools import cached_property, lru_cache

from . import syntax

MAX_GATE_SETS = 8


@dataclass(frozen=True)
class Paths:
    """The ways to get between two points of the pattern without consuming a
    character. ways pairs each set of assertions crossed (empty = none) with
    the number of parses that cross exactly those, capped at 2: we only need
    to tell one parse from several."""
    ways: frozenset

    @staticmethod
    def of(ways: dict) -> Paths:
        return Paths(frozenset(_capped(ways).items()))

    @cached_property
    def count(self) -> int:
        return min(2, sum(n for _, n in self.ways))

    @cached_property
    def free(self) -> bool:
        """Some parse crosses no assertion at all."""
        return any(not gates for gates, _ in self.ways)

    @cached_property
    def gates(self) -> frozenset:
        return frozenset().union(*(gates for gates, _ in self.ways))

    def then(self, other: Paths) -> Paths:
        return _then(self, other)

    def plus(self, other: Paths) -> Paths:
        ways = dict(self.ways)
        for gates, n in other.ways:
            ways[gates] = min(2, ways.get(gates, 0) + n)
        return Paths.of(ways)

    def committed(self) -> Paths:
        """An atomic group keeps the first parse that succeeds, so several
        internal parses look like one from outside."""
        return Paths(frozenset((gates, 1) for gates, _ in self.ways))

    def passing(self, holds: Callable[[object], bool]) -> int:
        """How many parses get past their assertions, given whether each holds."""
        return min(2, sum(n for gates, n in self.ways if all(holds(g) for g in gates)))


@lru_cache(maxsize=4096)
def _then(first: Paths, second: Paths) -> Paths:
    """Paths one after the other. Cached: nearly every pair is FREE x FREE,
    and long patterns make hundreds of thousands of these."""
    ways = {}
    for gates_a, n_a in first.ways:
        for gates_b, n_b in second.ways:
            key = gates_a | gates_b
            ways[key] = min(2, ways.get(key, 0) + n_a * n_b)
    return Paths.of(ways)


FREE = Paths(frozenset({(frozenset(), 1)}))


def gated(gate: str) -> Paths:
    return Paths(frozenset({(frozenset({gate}), 1)}))


def _capped(ways: dict) -> dict:
    """Bound the bookkeeping. Past MAX_GATE_SETS, keep the free parses and fold
    the rest into one unknown assertion, which simulation lets pass: an
    over-approximation, never a reason to call anything safe."""
    if len(ways) <= MAX_GATE_SETS:
        return ways
    folded = {frozenset({syntax.UNKNOWN}): min(2, sum(n for g, n in ways.items() if g))}
    if frozenset() in ways:
        folded[frozenset()] = ways[frozenset()]
    return folded


def possible(paths: Paths, from_start: bool, char_follows: bool) -> Paths | None:
    r"""Drop parses whose assertions cannot pass where the path sits: \A after
    a consumed character, \Z with a character still to read."""
    kept = {gates: n for gates, n in paths.ways
            if (from_start or syntax.START not in gates)
            and not (char_follows and syntax.STRICT_END in gates)}
    if len(kept) == len(paths.ways):
        return paths
    return Paths.of(kept) if kept else None
