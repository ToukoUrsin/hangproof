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


def components(nodes, successors) -> list[list]:
    """Strongly connected components (iterative Tarjan, so deep automata cannot
    overflow the stack), sinks first."""
    index, low, on_stack, stack, found = {}, {}, set(), [], []
    for root in nodes:
        if root in index:
            continue
        index[root] = low[root] = len(index)
        stack.append(root)
        on_stack.add(root)
        work = [(root, iter(successors(root)))]
        while work:
            node, pending = work[-1]
            for nxt in pending:
                if nxt not in index:
                    index[nxt] = low[nxt] = len(index)
                    stack.append(nxt)
                    on_stack.add(nxt)
                    work.append((nxt, iter(successors(nxt))))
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
        # loop in a lookahead body costs ~n at every start, like a loop in the
        # pattern. So a view also stands on the lookahead bodies inside it,
        # where reaching the body's end stops that sub-search. They never lead
        # back into the pattern, so they cannot make it match.
        lookaheads = nfa.lookaheads_within(scope)
        self.own = nfa.universe(scope)
        self.universe = self.own.union(*(nfa.universe(s) for s in lookaheads))
        self.dead = dead | {x for s in lookaheads
                            for x, paths in nfa.scope_exit[s].items() if paths.free}
        self.group = {x: self._atomic_group(x) for x in self.universe}
        self.edges = {x: self._edges_from(x) for x in self.universe}
        self.moves = {x: [e for e in edges if e.target not in self.dead]
                      for x, edges in self.edges.items()}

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

    def successors(self, state: tuple, mask: int = -1) -> list[tuple[int, tuple, bool]]:
        """Every way the runs in state can read one more character together:
        (characters, next state, twin), where twin marks two runs on one
        position taking the same edge by two different parses. Charged to the
        budget by the edges looked at, which is what it costs."""
        self._edges_seen = 0
        found = list(self._extend(state, 0, mask, []))
        self.budget.spend(1 + self._edges_seen)
        return found

    def _extend(self, state: tuple, i: int, mask: int, picks: list):
        if i == len(state):
            yield mask, tuple(edge.target for edge in picks), self._twin(state, picks)
            return
        moves = self.moves.get(state[i], ())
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
        bit = self.nfa.bit(subject[index])
        group = self.group[x]
        staying = [e for e in self.edges[x] if self.group.get(e.target) == group
                   and e.mask & bit and self.parses(e, subject, index)]
        return staying or self.edges[x]

    def step(self, states, subject: str, index: int) -> set[int]:
        """Exact simulation: positions reachable by reading subject[index]."""
        bit = self.nfa.bit(subject[index])
        self.budget.spend(1 + sum(len(self.edges[x]) for x in states))
        return {edge.target for x in states for edge in self.edges[x]
                if edge.mask & bit and self.parses(edge, subject, index)}

    def parses(self, edge: Edge, subject: str, index: int) -> int:
        """Parses along edge whose assertions hold at index: never more than the
        view counts (atomic groups keep one), nor than pass their gates."""
        return min(edge.count, self.nfa.parses(edge.paths, subject, index))

    def accepts(self, states, subject: str, index: int) -> bool:
        return any(x in self.accepting and self.nfa.parses(self.accepting[x], subject, index)
                   for x in states)
