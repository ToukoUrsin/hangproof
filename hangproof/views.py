"""The automaton as one backtracking search sees it, and runs of it in lockstep.

A View restricts the automaton to one search the matcher runs: the whole
match, or the body of an atomic group or lookahead, which the matcher runs as
a sub-search that stops at its first success. Its successors() steps k runs
at once on one shared character: the pair and triple products that the
EDA/IDA search of ambiguity.py walks.

The key decision is how atomic groups enter the products: runs that stand on
the same position inside an atomic group must read the rest of it the same
way, because the group keeps one parse and never revisits it. Without that
rule (a++)+$ would look exponential; with it, it is not.
"""
from __future__ import annotations

from dataclasses import dataclass
from functools import reduce
from typing import NamedTuple

from .budget import Budget
from .nfa import ATOMIC, NFA
from .paths import Paths


class Step(NamedTuple):
    """One way the runs of a product state read one more character."""
    mask: int      # the characters they can all read
    state: tuple   # where the runs stand afterwards
    twin: bool     # two runs on one position took one edge by two different parses

# building a successor tuple (and checking it for twins) costs a few times
# more than looking at an edge
TUPLE_COST = 4


def _members(bits: int) -> set[int]:
    """The positions in a bit set."""
    found = set()
    while bits:
        low = bits & -bits
        found.add(low.bit_length() - 1)
        bits ^= low
    return found


@dataclass(frozen=True)
class Edge:
    target: int
    mask: int
    count: int        # parses along the edge, as this view's search sees them
    paths: Paths      # the same parses with their assertions, for exact simulation
    exits: bool       # leaves the atomic group its source lies in


class View:
    """The automaton as one backtracking search sees it: the whole match (the
    top scope), or the body of one atomic group or lookahead, which the matcher
    runs as a sub-search that ends at its first success and is never re-entered.
    """

    def __init__(self, nfa: NFA, scope: int, dead: set[int], accepting: dict,
                 budget: Budget) -> None:
        self.nfa = nfa
        self.scope = scope
        self.budget = budget
        self.accepting = accepting
        # The matcher's work includes the sub-searches its lookaheads run: a
        # loop in a lookahead body reads its run at every start, like a loop in
        # the pattern, even when the body then succeeds ((?=[ab]*)\A: the
        # success only ends the sub-search, and \A then fails the start). So a
        # view also stands on the lookahead bodies inside it. They never lead
        # back into the pattern, so they cannot make it match.
        lookaheads = nfa.lookaheads_within(scope)
        self.own = nfa.universe(scope)
        self.universe = self.own.union(*(nfa.universe(s) for s in lookaheads))
        self.dead = dead
        self.group = {x: self._atomic_group(x) for x in self.universe}
        self.edges = {x: self._edges_from(x) for x in self.universe}
        self.moves = {x: [e for e in edges if e.target not in self.dead]
                      for x, edges in self.edges.items()}
        self._target_bits: dict[tuple, int] = {}
        self._gated_edges: dict[int, list[Edge]] = {}

    def _atomic_group(self, x: int) -> int | None:
        """The atomic group directly inside this view that contains x, if any."""
        scopes = self.nfa.positions[x].scopes
        depth = len(self.nfa.scopes[self.scope].path)
        if len(scopes) > depth and self.nfa.scopes[scopes[depth]].kind == ATOMIC:
            return scopes[depth]
        return None

    def _edges_from(self, x: int) -> list[Edge]:
        """Edges made by this scope or the scopes nested in it. Edges made
        outside (the loop around an atomic group, say) are not part of this
        sub-search. Parses inside a nested atomic group count once: the group
        keeps its first success. Staying in it and leaving it are not two
        parses either: the group decides that and never revisits it."""
        found = []
        for y, by_scope in self.nfa.edges[x].items():
            mask = self.nfa.positions[y].mask
            if y not in self.universe or not mask:
                continue
            seen = {s: p for s, p in by_scope.items() if self.scope in self.nfa.scopes[s].path}
            if not seen:
                continue
            own = min(2, sum(p.count for s, p in seen.items() if s == self.scope))
            count = max(own, 1 if any(s != self.scope for s in seen) else 0)
            paths = reduce(Paths.plus, seen.values())
            group = self.group[x]
            exits = group is not None and any(group not in self.nfa.scopes[s].path for s in seen)
            found.append(Edge(y, mask, count, paths, exits))
        return found

    def successors(self, state: tuple, mask: int = -1,
                   through_dead: bool = False) -> list[Step]:
        """Every way the runs in state can read one more character together.
        through_dead also steps onto positions where the match may end, which
        is right for exploring what is reachable but not for pumping. Charged
        to the budget by the edges looked at, which is what it costs."""
        steps = self.edges if through_dead else self.moves
        looked_at: list[int] = []
        found = list(self._extend(state, 0, mask, [], steps, looked_at))
        self.budget.spend(1 + sum(looked_at) + TUPLE_COST * len(found))
        return found

    @property
    def independent(self) -> bool:
        """No atomic group inside: runs in lockstep then only share the
        characters they read, so a product on a fixed word splits into
        single runs."""
        return all(group is None for group in self.group.values())

    def reach(self, states: set[int], word: str) -> set[int]:
        """Positions one run can stand on after reading word (assertions
        assumed to pass, as in the products)."""
        for ch in word:
            bit = self.nfa.bit(ch)
            self.budget.spend(1 + len(states))
            found = 0
            for x in states:
                found |= self._targets_on(x, bit, live_only=True, plain_only=False)
            states = _members(found)
        return states

    def _targets_on(self, x: int, bit: int, live_only: bool, plain_only: bool) -> int:
        """The targets of x's edges that accept the character bit, as one bit
        set (cached): in a*a*...a* every position has hundreds of edges, and
        set unions of them were the cost of every simulation step."""
        key = (x, bit, live_only, plain_only)
        if key not in self._target_bits:
            edges = self.moves.get(x, ()) if live_only else self.edges[x]
            found = 0
            for edge in edges:
                if edge.mask & bit and not (plain_only and edge.paths.gates):
                    found |= 1 << edge.target
            self._target_bits[key] = found
        return self._target_bits[key]

    def _extend(self, state: tuple, i: int, mask: int, picks: list, steps: dict,
                looked_at: list[int]):
        """Choose an edge for run i, then for the runs after it; looked_at
        collects how many edges were looked at, for the budget."""
        if i == len(state):
            yield Step(mask, tuple(edge.target for edge in picks), self._twin(state, picks))
            return
        moves = steps.get(state[i], ())
        looked_at.append(len(moves))
        for edge in moves:
            narrowed = mask & edge.mask
            if narrowed and self._consistent(state, picks, i, edge):
                picks.append(edge)
                yield from self._extend(state, i + 1, narrowed, picks, steps, looked_at)
                picks.pop()

    def _consistent(self, state: tuple, picks: list, i: int, edge: Edge) -> bool:
        """Runs standing on one position inside an atomic group read the rest of
        it identically, because the group keeps one parse; they can part only
        by leaving the group together. A run that enters a lookahead body is
        not another parse of the group but the side search the lookahead runs
        from there ((?>a(?=a[a-c]+b))+ rescans the run at every round), so it
        may always part."""
        if self.group[state[i]] is None or edge.target not in self.own:
            return True
        return all(picks[j].target == edge.target or (picks[j].exits and edge.exits)
                   or picks[j].target not in self.own
                   for j in range(i) if state[j] == state[i])

    @staticmethod
    def _twin(state: tuple, picks: list) -> bool:
        return any(state[i] == state[j] and picks[i] is picks[j] and picks[i].count > 1
                   for j in range(len(state)) for i in range(j))

    def committed_edges(self, x: int, subject: str, index: int) -> list[Edge]:
        """The edges a run at x inside an atomic group takes when the group
        holds on as long as it can: leaving only if staying is impossible."""
        return self._staying(x, subject, index) or self.edges[x]

    def holds_on(self, x: int, subject: str, index: int) -> bool:
        """Would a run at x stay inside its atomic group on subject[index]?
        Then the group has not finished there, so the match cannot end there."""
        return (self.group[x] is not None and index < len(subject)
                and bool(self._staying(x, subject, index)))

    def _staying(self, x: int, subject: str, index: int) -> list[Edge]:
        bit = self.nfa.bit(subject[index])
        group = self.group[x]
        return [e for e in self.edges[x] if self.group.get(e.target) == group
                and e.mask & bit and self.parses(e, subject, index)]

    def step(self, states, subject: str, index: int, known: int | None = None) -> set[int]:
        """Exact simulation: positions reachable by reading subject[index]
        (see NFA.parses for known; what is undecided does not pass)."""
        bit = self.nfa.bit(subject[index])
        self.budget.spend(1 + len(states))
        found = 0
        for x in states:
            found |= self._targets_on(x, bit, live_only=False, plain_only=True)
            for edge in self._gated(x):
                if edge.mask & bit and self.parses(edge, subject, index, known):
                    found |= 1 << edge.target
        return _members(found)

    def _gated(self, x: int) -> list[Edge]:
        """x's edges that cross an assertion: those are evaluated one by one."""
        if x not in self._gated_edges:
            self._gated_edges[x] = [edge for edge in self.edges[x] if edge.paths.gates]
        return self._gated_edges[x]

    def parses(self, edge: Edge, subject: str, index: int, known: int | None = None) -> int:
        """Parses along edge whose assertions hold at index: never more than the
        view counts (atomic groups keep one), nor than pass their gates."""
        return min(edge.count, self.nfa.parses(edge.paths, subject, index, known))

    def accepts(self, states, subject: str, index: int, known: int | None = None) -> bool:
        """Does a run in states surely succeed at index?"""
        return any(x in self.accepting
                   and self.nfa.parses(self.accepting[x], subject, index, known)
                   for x in states)
