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

from collections import deque
from dataclasses import dataclass
from functools import reduce

from .nfa import NFA, Budget
from .paths import Paths


def shortest_path(source, goal, neighbours, limit: int,
                  budget: Budget) -> tuple[int, ...] | None:
    """Breadth-first search for the shortest word leading from source to goal,
    as one character set per step; neighbours(state) yields (character set,
    next state). None when goal is not found within limit states."""
    parents = {source: None}
    queue = deque([source])
    while queue:
        budget.check()
        state = queue.popleft()
        if state == goal:
            letters = []
            while parents[state] is not None:
                state, mask = parents[state]
                letters.append(mask)
            return tuple(reversed(letters))
        for mask, nxt in neighbours(state):
            if nxt not in parents:
                if len(parents) >= limit:
                    return None
                parents[nxt] = (state, mask)
                queue.append(nxt)
    return None


def _members(bits: int) -> set[int]:
    """The positions in a bit set."""
    found = set()
    while bits:
        low = bits & -bits
        found.add(low.bit_length() - 1)
        bits ^= low
    return found


def components(nodes, successors, budget: Budget) -> list[list]:
    """Strongly connected components (iterative Tarjan, so deep automata cannot
    overflow the stack), sinks first."""
    index, low, on_stack, stack, found = {}, {}, set(), [], []

    def visit(node):
        following = list(successors(node))
        budget.spend(1 + len(following))
        return iter(following)

    for root in nodes:
        if root in index:
            continue
        index[root] = low[root] = len(index)
        stack.append(root)
        on_stack.add(root)
        work = [(root, visit(root))]
        while work:
            node, pending = work[-1]
            for nxt in pending:
                if nxt not in index:
                    index[nxt] = low[nxt] = len(index)
                    stack.append(nxt)
                    on_stack.add(nxt)
                    work.append((nxt, visit(nxt)))
                    break
                if nxt in on_stack:
                    low[node] = min(low[node], index[nxt])
            else:
                work.pop()
                if work:
                    parent = work[-1][0]
                    low[parent] = min(low[parent], low[node])
                if low[node] == index[node]:
                    component = []
                    while True:
                        member = stack.pop()
                        on_stack.discard(member)
                        component.append(member)
                        if member == node:
                            break
                    found.append(component)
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
        self._targets: dict[tuple, int] = {}

    def _atomic_group(self, x: int) -> int | None:
        """The atomic group directly inside this view that contains x, if any."""
        scopes = self.nfa.positions[x].scopes
        depth = len(self.nfa.scopes[self.scope].path)
        if len(scopes) > depth and self.nfa.scopes[scopes[depth]].kind == "atomic":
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
                   through_dead: bool = False) -> list[tuple[int, tuple, bool]]:
        """Every way the runs in state can read one more character together:
        (characters, next state, twin), where twin marks two runs on one
        position taking the same edge by two different parses. through_dead
        also steps onto positions where the match may end, which is right for
        exploring what is reachable but not for pumping. Charged to the
        budget by the edges looked at, which is what it costs."""
        self._steps = self.edges if through_dead else self.moves
        self._edges_seen = 0
        found = list(self._extend(state, 0, mask, []))
        # building a successor tuple (and checking it for twins) costs a few
        # times more than looking at an edge
        self.budget.spend(1 + self._edges_seen + 4 * len(found))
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
        if key not in self._targets:
            edges = self.moves.get(x, ()) if live_only else self.edges[x]
            found = 0
            for edge in edges:
                if edge.mask & bit and not (plain_only and edge.paths.gates):
                    found |= 1 << edge.target
            self._targets[key] = found
        return self._targets[key]

    def _extend(self, state: tuple, i: int, mask: int, picks: list):
        if i == len(state):
            yield mask, tuple(edge.target for edge in picks), self._twin(state, picks)
            return
        moves = self._steps.get(state[i], ())
        self._edges_seen += len(moves)
        for edge in moves:
            narrowed = mask & edge.mask
            if narrowed and self._consistent(state, picks, i, edge):
                picks.append(edge)
                yield from self._extend(state, i + 1, narrowed, picks)
                picks.pop()

    def _consistent(self, state: tuple, picks: list, i: int, edge: Edge) -> bool:
        """Runs standing on one position inside an atomic group read the rest of
        it identically, because the group keeps one parse; they can part only
        by leaving the group together."""
        if self.group[state[i]] is None:
            return True
        return all(picks[j].target == edge.target or (picks[j].exits and edge.exits)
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

    def step(self, states, subject: str, index: int) -> set[int]:
        """Exact simulation: positions reachable by reading subject[index]."""
        bit = self.nfa.bit(subject[index])
        self.budget.spend(1 + len(states))
        found = 0
        for x in states:
            found |= self._targets_on(x, bit, live_only=False, plain_only=True)
            for edge in self._gated(x):
                if edge.mask & bit and self.parses(edge, subject, index):
                    found |= 1 << edge.target
        return _members(found)

    def _gated(self, x: int) -> list[Edge]:
        """x's edges that cross an assertion: those are evaluated one by one."""
        key = (x, "gated")
        if key not in self._targets:
            self._targets[key] = [edge for edge in self.edges[x] if edge.paths.gates]
        return self._targets[key]

    def parses(self, edge: Edge, subject: str, index: int) -> int:
        """Parses along edge whose assertions hold at index: never more than the
        view counts (atomic groups keep one), nor than pass their gates."""
        return min(edge.count, self.nfa.parses(edge.paths, subject, index))

    def accepts(self, states, subject: str, index: int) -> bool:
        return any(x in self.accepting and self.nfa.parses(self.accepting[x], subject, index)
                   for x in states)
