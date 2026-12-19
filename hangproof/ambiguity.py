"""Find pumps: strings whose repetition makes CPython's backtracking matcher do
exponential or polynomial work, with a prefix that reaches them and a suffix
that makes the match fail, so that the matcher has to try every parse.

Method: Weideman, van der Merwe, Berglund and Watson, "Analyzing matching time
behavior of backtracking regular expression matchers by using ambiguity of
NFA" (CIAA 2016), applied to the automaton of nfa.py:

* EDA, exponential: in the product of the automaton with itself, a pair (q, q)
  lies on one cycle with a pair (p, r), p != r, or the cycle takes an edge
  with two parses. The string w read round the cycle leads from q back to q
  in two ways, so w * n has 2^n parses, and a failing match tries them all.
* IDA, polynomial: loops C1 ... Ck and one string w that loops in Ci, leads
  from Ci to Ci+1 and loops in Ci+1 (a path in the triple product). w * n can
  be split between the k loops in ~n^(k-1) ways, each tried at cost ~n.

Dead ends follow the matcher: re.match and re.search stop at the first
success, so a run that reaches a position where the match may end is not a
backtracking path (the spike's finding 3); re.fullmatch succeeds only at the
end of the string. re.search also tries every start position, which the
automaton models as a scan loop in front of the pattern.

The product search assumes every assertion passes. So each candidate is then
checked by counting the automaton's runs on prefix + pump * n with assertions
evaluated exactly: a pump whose run count does not grow faster than the
string is dropped, and the polynomial degree is capped by the measured growth.
"""
from __future__ import annotations

import math
from collections import deque
from dataclasses import dataclass
from functools import reduce

from . import syntax
from .model import Pump
from .nfa import NFA, START, TOP_SCOPE, Budget, BudgetExceeded, Paths, build

__all__ = ["Analysis", "analyse", "MODES", "BUDGET_EXCEEDED"]

MODES = ("search", "match", "fullmatch")
DEFAULT_BUDGET_S = 1.0
BUDGET_EXCEEDED = "analysis budget exceeded"
MAX_PRODUCT_STATES = 100_000
MAX_LINK_SEARCH_STATES = 5_000
MAX_LINK_CANDIDATES = 8
MAX_CHAIN_WORDS = 12
MAX_LEADS = 48             # distinct search states tried in front of a pump
MAX_PUMPS = 8
GROWTH_PUMPS = 32           # run counts are compared at n = 32 and n = 64 pumps
SUPERLINEAR = 1.5           # log2 of the growth when n doubles: 1 is linear, 2 quadratic


@dataclass(frozen=True)
class Analysis:
    """Static result: the pumps found (steepest first), the constructs that
    were not analysed, and notes on every approximation that was made."""
    pumps: tuple[Pump, ...]
    unsupported: tuple[str, ...]
    notes: tuple[str, ...]

    @property
    def safe(self) -> bool:
        """No pump found and nothing left unanalysed."""
        return not self.pumps and not self.unsupported


def analyse(pattern: str, flags: int = 0, mode: str = "search",
            budget_s: float = DEFAULT_BUDGET_S) -> Analysis:
    """Can re.<mode>(pattern, s, flags) backtrack super-linearly in len(s)?

    Raises syntax.InvalidPattern for anything re.compile rejects. Never takes
    much longer than budget_s: past it the analysis stops, keeps the pumps
    found so far and reports BUDGET_EXCEEDED as unsupported, so the pattern
    is not called safe.
    """
    if mode not in MODES:
        raise ValueError(f"mode must be one of {', '.join(MODES)}, not {mode!r}")
    budget = Budget(budget_s)
    try:
        parsed = syntax.parse(pattern, flags)
    except RecursionError:
        return _unfinished((), (), ())
    finder = None
    try:
        automaton = build(parsed, mode == "search", budget)
        finder = _PumpFinder(automaton, mode, budget)
        finder.run()
    except (BudgetExceeded, RecursionError):
        found = finder.pumps if finder else []
        notes = parsed.notes + (finder.automaton.notes + tuple(finder.notes) if finder else ())
        return _unfinished(found, parsed.unsupported, notes)
    notes = parsed.notes + automaton.notes + tuple(finder.notes)
    return Analysis(_steepest_first(finder.pumps), parsed.unsupported, _unique(notes))


def _unfinished(pumps, unsupported, notes) -> Analysis:
    explanation = (f"{BUDGET_EXCEEDED}: the pattern is too large or too nested to finish "
                   f"in time; pumps found so far are kept, but it is not called safe")
    return Analysis(_steepest_first(pumps), _unique(tuple(unsupported) + (BUDGET_EXCEEDED,)),
                    _unique(tuple(notes) + (explanation,)))


def _unique(items) -> tuple:
    return tuple(dict.fromkeys(items))


def _steepest_first(pumps) -> tuple[Pump, ...]:
    ordered = sorted(pumps, key=lambda p: (p.kind != "exponential", -(p.degree or 0),
                                           len(p.pump), len(p.prefix)))
    kept = {}
    for pump in ordered:
        kept.setdefault((pump.kind, pump.where), pump)
    return tuple(kept.values())[:MAX_PUMPS]


def _shortest_word(nfa: NFA, source, goal, neighbours, limit: int) -> str | None:
    """Breadth-first search for the shortest string leading from source to
    goal; neighbours(state) yields (character mask, next state)."""
    parents = {source: None}
    queue = deque([source])
    while queue:
        state = queue.popleft()
        if state == goal:
            letters = []
            while parents[state] is not None:
                state, mask = parents[state]
                letters.append(nfa.char(mask))
            return "".join(reversed(letters))
        for mask, nxt in neighbours(state):
            if nxt not in parents:
                if len(parents) >= limit:
                    return None
                parents[nxt] = (state, mask)
                queue.append(nxt)
    return None


def _components(nodes, successors) -> list[list]:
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
class _Edge:
    target: int
    mask: int
    count: int        # parses along the edge, as this view's search sees them
    paths: Paths      # the same parses with their assertions, for exact simulation
    exits: bool       # leaves the atomic group its source lies in


class _View:
    """The automaton as one backtracking search sees it: the whole match (the
    top scope), or the body of one atomic group or lookahead, which the matcher
    runs as a sub-search that ends at its first success and is never re-entered.
    """

    def __init__(self, nfa: NFA, scope: int, dead: set[int], accepting: dict) -> None:
        self.nfa = nfa
        self.scope = scope
        self.dead = dead
        self.accepting = accepting
        self.universe = nfa.universe(scope)
        self.group = {x: self._atomic_group(x) for x in self.universe}
        self.edges = {x: self._edges_from(x) for x in self.universe}
        self.moves = {x: [e for e in edges if e.target not in dead]
                      for x, edges in self.edges.items()}

    def _atomic_group(self, x: int) -> int | None:
        """The atomic group directly inside this view that contains x, if any."""
        scopes = self.nfa.positions[x].scopes
        depth = len(self.nfa.scopes[self.scope].path)
        if len(scopes) > depth and self.nfa.scopes[scopes[depth]].kind == "atomic":
            return scopes[depth]
        return None

    def _edges_from(self, x: int) -> list[_Edge]:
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
            found.append(_Edge(y, mask, count, paths, exits))
        return found

    def successors(self, state: tuple, mask: int = -1):
        """Every way the runs in state can read one more character together:
        (characters, next state, twin), where twin marks two runs on one
        position taking the same edge by two different parses."""
        yield from self._extend(state, 0, mask, [])

    def _extend(self, state: tuple, i: int, mask: int, picks: list):
        if i == len(state):
            yield mask, tuple(edge.target for edge in picks), self._twin(state, picks)
            return
        for edge in self.moves.get(state[i], ()):
            narrowed = mask & edge.mask
            if narrowed and self._consistent(state, picks, i, edge):
                picks.append(edge)
                yield from self._extend(state, i + 1, narrowed, picks)
                picks.pop()

    def _consistent(self, state: tuple, picks: list, i: int, edge: _Edge) -> bool:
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

    def step(self, states, subject: str, index: int) -> set[int]:
        """Exact simulation: positions reachable by reading subject[index]."""
        bit = self.nfa.bit(subject[index])
        return {edge.target for x in states for edge in self.edges[x]
                if edge.mask & bit and self.parses(edge, subject, index)}

    def parses(self, edge: _Edge, subject: str, index: int) -> int:
        """Parses along edge whose assertions hold at index: never more than the
        view counts (atomic groups keep one), nor than pass their gates."""
        return min(edge.count, self.nfa.parses(edge.paths, subject, index))

    def accepts(self, states, subject: str, index: int) -> bool:
        return any(x in self.accepting and self.nfa.parses(self.accepting[x], subject, index)
                   for x in states)


class _PumpFinder:
    """Runs the EDA and IDA searches over every view and keeps what survives
    the growth check."""

    def __init__(self, automaton: NFA, mode: str, budget: Budget) -> None:
        self.automaton = automaton
        self.mode = mode
        self.budget = budget
        self.pumps: list[Pump] = []
        self.notes: list[str] = []
        # A position where the whole match may end is a dead end for backtracking,
        # except under fullmatch, which must also reach the end of the string.
        self.top_dead = set() if mode == "fullmatch" else {
            x for x, paths in automaton.final.items() if paths.free}
        self._lead_cache: tuple[list[str], bool] | None = None
        self.killers = sorted(automaton.alphabet, key=lambda c: (c.isalnum(), c.isspace(), c == "\n"))

    def run(self) -> None:
        views = []
        for scope in range(len(self.automaton.scopes)):
            self.budget.check()
            # a lookbehind body has a fixed width: it cannot loop, so holds no pump
            if self.automaton.scopes[scope].kind != "lookbehind":
                views.append(self._view(scope))
        self.top_view = views[TOP_SCOPE]
        pair_graphs = [self._exponential(view) for view in views]
        if any(p.kind == "exponential" for p in self.pumps):
            return   # nothing polynomial can be steeper
        for view, pairs in zip(views, pair_graphs):
            self._polynomial(view, pairs)

    def _view(self, scope: int) -> _View:
        if scope == TOP_SCOPE:
            return _View(self.automaton, scope, self.top_dead, self.automaton.final)
        exits = self.automaton.scope_exit[scope]
        return _View(self.automaton, scope, {x for x, p in exits.items() if p.free}, exits)

    def _starts(self, view: _View) -> list[tuple[int, int]]:
        if view.scope == TOP_SCOPE:
            return [(START, START)]
        return [(y, y) for y in self.automaton.scope_entry[view.scope]
                if y in view.universe and y not in view.dead]

    # EDA

    def _exponential(self, view: _View) -> dict:
        """Explore the pair product from the view's entry and report one pump
        per strongly connected component that holds an EDA cycle."""
        scan = self.automaton.search_scan
        graph, queue = {}, deque(self._starts(view))
        seen = set(queue)
        while queue:
            self.budget.check()
            state = queue.popleft()
            # The scan is never re-entered, so no pair holding it lies on a
            # cycle with a diagonal pair; with it, a long literal would square
            # the pair space for nothing.
            graph[state] = [step for step in view.successors(state) if scan not in step[1]]
            for _, nxt, _ in graph[state]:
                if nxt not in seen:
                    if len(seen) >= MAX_PRODUCT_STATES:
                        raise BudgetExceeded("size")
                    seen.add(nxt)
                    queue.append(nxt)
        for members in _components(graph, lambda s: [n for _, n, _ in graph[s]]):
            if len(self.pumps) >= MAX_PUMPS:
                break
            self.budget.check()
            cycle = self._eda_cycle(graph, set(members))
            if cycle is not None:
                position, word = cycle
                self._report(view, "exponential", None, position, word, self._loop_text(view, position))
        return graph

    def _eda_cycle(self, graph: dict, members: set) -> tuple[int, str] | None:
        """(q, w): w leads from q back to q along two different paths."""
        diagonal = [s for s in members if s[0] == s[1]]
        if not diagonal:
            return None

        def inside(state):
            return ((mask, nxt) for mask, nxt, _ in graph[state] if nxt in members)

        def word(source, goal):
            return _shortest_word(self.automaton, source, goal, inside, len(members) + 1)

        for state in diagonal:
            for mask, nxt, twin in graph[state]:
                if twin and nxt in members:
                    return state[0], self.automaton.char(mask) + word(nxt, state)
        apart = next((s for s in members if s[0] != s[1]), None)
        if apart is None:
            return None
        return diagonal[0][0], word(diagonal[0], apart) + word(apart, diagonal[0])

    # IDA

    def _polynomial(self, view: _View, pairs: dict) -> None:
        """Find the longest chain of loops that one pump string links, and
        report it with degree = number of loops in the chain."""
        loops = self._loops(view)
        links = self._links(view, loops, pairs)
        if not links:
            return
        words = list(dict.fromkeys(links.values()))
        if len(words) > 1:
            words.append("".join(words))
        best = None
        for word in words[:MAX_CHAIN_WORDS]:
            found = self._chain(view, loops, links, word, pairs)
            if found and (best is None or (len(found[0]), -len(word)) > (len(best[0]), -len(best[2]))):
                best = (*found, word)
        if best is None:
            return
        chain, holding, word = best
        if self._scan_is_idle(loops[chain[0]], word):
            chain = chain[1:]
        if len(chain) < 2:
            return
        where = " then ".join(self._innermost_loop(min(loops[i])) for i in chain)
        self._report(view, "polynomial", len(chain), holding[chain[0], chain[1]], word,
                     self._scoped(view, where))

    def _scan_is_idle(self, component: frozenset, word: str) -> bool:
        """Whether the search scan adds no degree to this chain.

        re.search moves to the next start only when the current one fails, so
        the scan costs a factor n only if the starts inside the pumps are
        reached. They are not if, whatever comes before the pumps (every lead,
        see _leads) and whatever comes after them, the match succeeds at a
        start before the pumps. Decided only when the leads are complete and
        simulation is exact, since a simulated match must then be a real one.
        """
        scan = self.automaton.search_scan
        leads, complete = self._leads()
        if scan not in component or not complete or not self.automaton.exact:
            return False
        idle = all(self._succeeds(self.top_view, START, lead, lead + word * 3 + ending,
                                  last_start=len(lead))
                   for lead in leads for ending in self.killers + [""])
        if idle:
            self._note(f"re.search succeeds before reaching {word!r} * n whatever surrounds "
                       f"it, so trying later starts adds nothing")
        return idle

    def _loops(self, view: _View) -> list[frozenset[int]]:
        """Components of live positions that can repeat, sources first."""
        def successors(x):
            return [e.target for e in view.moves.get(x, ())]

        live = [x for x in view.universe if x not in view.dead]
        found = []
        for component in reversed(_components(live, successors)):
            self.budget.check()
            members = frozenset(component)
            if len(members) > 1 or members & set(successors(component[0])):
                found.append(members)
        return found

    def _links(self, view: _View, loops: list, pairs: dict) -> dict[tuple[int, int], str]:
        """(i, j) -> a string that loops in loops[i], leads into loops[j] and
        loops there, found in the triple product."""
        links = {}
        for i, j in self._ordered_pairs(view, loops):
            for p, r in self._link_candidates(loops[i], loops[j], pairs):
                self.budget.check()
                word = _shortest_word(self.automaton, (p, p, r), (p, r, r),
                                      lambda s: ((m, n) for m, n, _ in view.successors(s)),
                                      MAX_LINK_SEARCH_STATES)
                if word:
                    links[i, j] = word
                    break
        return links

    def _ordered_pairs(self, view: _View, loops: list) -> list[tuple[int, int]]:
        """Pairs of loops where the second is reachable from the first."""
        component_of = {x: i for i, members in enumerate(loops) for x in members}
        pairs = []
        for i, members in enumerate(loops):
            seen, queue = set(members), deque(members)
            while queue:
                self.budget.check()
                for edge in view.moves.get(queue.popleft(), ()):
                    if edge.target not in seen:
                        seen.add(edge.target)
                        queue.append(edge.target)
            pairs += sorted({(i, component_of[x]) for x in seen
                             if component_of.get(x, i) != i})
        return pairs

    def _link_candidates(self, first: frozenset, second: frozenset, pairs: dict):
        """Pairs of positions (p in first, r in second) that two runs can occupy
        at once; only those can be linked. The scan is beside every position
        (pairs leave it out, see _exponential)."""
        found = 0
        for p in sorted(first):
            for r in sorted(second):
                if (p, r) in pairs or p == self.automaton.search_scan:
                    yield p, r
                    found += 1
                    if found >= MAX_LINK_CANDIDATES:
                        return

    def _chain(self, view: _View, loops: list, links: dict, word: str, pairs: dict):
        """Longest chain of loops linked by word itself: (component indices,
        {linked pair: position to pump from}), or None if word links nothing."""
        holding = {}
        for (i, j) in links:
            start = self._link_holds(view, loops[i], loops[j], word, pairs)
            if start is not None:
                holding[i, j] = start
        if not holding:
            return None
        longest = {}
        for i in reversed(range(len(loops))):    # loops are sources first
            nexts = [longest[j] for (a, j) in holding if a == i and j in longest]
            longest[i] = [i] + max(nexts, key=len, default=[])
        return max(longest.values(), key=len), holding

    def _link_holds(self, view: _View, first, second, word: str, pairs: dict) -> int | None:
        """A position p of first such that word loops at p, leads from p to some
        r of second and loops at r, all three runs reading it together."""
        for p, r in self._link_candidates(first, second, pairs):
            states = {(p, p, r)}
            for ch in word:
                self.budget.check()
                bit = self.automaton.bit(ch)
                states = {nxt for s in states for _, nxt, _ in view.successors(s, bit)}
            if (p, r, r) in states:
                return p
        return None

    # Reporting

    def _report(self, view: _View, kind: str, degree: int | None, position: int,
                word: str, where: str) -> None:
        """Turn a candidate into a Pump if a prefix reaches it and the growth
        check confirms it; the degree claimed is the smaller of the chain
        length and the measured growth."""
        prefix = self._prefix(view.scope, position)
        if prefix is None:
            return
        attack = self._failing_attack(view, position, prefix, word)
        if attack is None:
            self._note(f"no prefix and suffix make the match fail around {word!r} * n in the "
                       f"model; the matcher may succeed before backtracking through every parse")
            attack = prefix, self.killers[0]
        prefix, suffix = attack
        growth = self._growth(view, position, prefix, word)
        if growth < SUPERLINEAR:
            self._note(f"dropped the pump {word!r} at {where}: with assertions evaluated, the "
                       f"work grows only linearly ({growth:.2f} doublings per doubling of n)")
            return
        if kind == "polynomial":
            degree = min(degree, round(growth))
            if degree < 2:
                return
        self.pumps.append(Pump(kind, degree, prefix, word, suffix, where))

    def _prefix(self, scope: int, target: int) -> str | None:
        """Shortest string that brings a run from the start to target without
        passing a position where the match could already succeed."""
        if target == self.automaton.search_scan:
            return ""   # the scan stands for "any number of characters before the start"
        allowed = self.automaton.allows_prefix(scope)
        positions = self.automaton.positions

        def neighbours(x):
            for y in self.automaton.edges[x]:
                if y in allowed and positions[y].mask and (y == target or y not in self.top_dead):
                    yield positions[y].mask, y

        return _shortest_word(self.automaton, START, target, neighbours, len(positions) + 1)

    def _failing_attack(self, view: _View, position: int, prefix: str,
                        word: str) -> tuple[str, str] | None:
        r"""(prefix, suffix) such that no run succeeds on prefix + word * n + suffix,
        so the matcher has to backtrack through every parse before giving up.

        Under re.search what stands before the pumps matters as much as what
        follows them: in ^\s+|\s+$ the first alternative succeeds at once on
        "   x" but fails on "x   x". So every lead (see _leads) is tried in
        front of the prefix; the search scan lets a run reach the pump after
        any lead."""
        leads = self._leads()[0] if view.scope == TOP_SCOPE else [""]
        for lead in leads:
            body = lead + prefix + word * 3
            for ending in self.killers + [""]:
                if not self._succeeds(view, position, lead + prefix, body + ending):
                    return lead + prefix, ending
        return None

    def _leads(self) -> tuple[list[str], bool]:
        """Short strings that put re.search in every distinct state it can be in
        before the pumps begin, without having succeeded yet; and whether that
        list is complete. Two leads are the same state when they leave the
        same automaton positions alive and end in the same kind of character:
        all an assertion at the next index can see of the past is whether
        there is one, whether it is a word character and whether it is a
        newline.

        Without the scan (match, fullmatch) nothing may precede the pattern's
        own prefix, so the only lead is the empty one."""
        if self._lead_cache is not None:
            return self._lead_cache
        scan = self.automaton.search_scan
        if scan is None:
            self._lead_cache = [""], False
            return self._lead_cache
        leads, seen, frontier = [], set(), [""]
        while frontier and len(leads) < MAX_LEADS:
            lead = frontier.pop(0)
            # a sentinel after the lead keeps $ and \Z from seeing an end there
            alive = self._run(self.top_view, {START}, lead + "\x00", 0, len(lead), True)
            key = (frozenset(alive), self._look_back(lead)) if alive is not None else None
            if key is None or key in seen:
                continue
            seen.add(key)
            leads.append(lead)
            frontier.extend(lead + ch for ch in self.automaton.alphabet)
        self._lead_cache = leads, not frontier
        return self._lead_cache

    def _look_back(self, lead: str) -> tuple[bool, bool] | None:
        r"""What \b, \B and multiline ^ at the end of lead can see of it."""
        if not lead:
            return None
        return syntax.is_word_char(lead[-1], self.automaton.ascii_only), lead[-1] == "\n"

    def _runs_from(self, view: _View, position: int, prefix: str) -> tuple[dict[int, int], int]:
        """Where the matcher stands when the pump begins: the whole match starts
        at index 0; a sub-search starts at the pump's position after prefix."""
        if view.scope == TOP_SCOPE:
            return {START: 1}, 0
        return {position: 1}, len(prefix)

    def _growth(self, view: _View, position: int, prefix: str, word: str) -> float:
        """log2 of how much the automaton's run count grows when the number of
        pumps doubles. Runs of the automaton include every path the matcher
        can take, so a pump whose count stays linear here cannot hang it."""
        small = self._work(view, position, prefix, prefix + word * GROWTH_PUMPS)
        large = self._work(view, position, prefix, prefix + word * (2 * GROWTH_PUMPS))
        return math.log2(large / small) if small else 0.0

    def _work(self, view: _View, position: int, prefix: str, subject: str) -> int:
        counts, start = self._runs_from(view, position, prefix)
        total = 0
        for index in range(start, len(subject)):
            self.budget.check()
            bit = self.automaton.bit(subject[index])
            following = {}
            for x, runs in counts.items():
                for edge in view.edges[x]:
                    if edge.mask & bit:
                        parses = view.parses(edge, subject, index)
                        if parses:
                            following[edge.target] = following.get(edge.target, 0) + runs * parses
            counts = following
            total += sum(counts.values())
        return total

    def _succeeds(self, view: _View, position: int, prefix: str, subject: str,
                  last_start: int | None = None) -> bool:
        """Exact simulation: does some run succeed on subject? For the top scope
        under fullmatch only the end of the string counts. last_start stops the
        search scan there, so only starts up to that index are tried."""
        runs, start = self._runs_from(view, position, prefix)
        anywhere = view.scope != TOP_SCOPE or self.mode != "fullmatch"
        alive = self._run(view, set(runs), subject, start, len(subject), anywhere, last_start)
        return alive is None or view.accepts(alive, subject, len(subject))

    def _run(self, view: _View, states: set[int], subject: str, start: int, stop: int,
             anywhere: bool, last_start: int | None = None) -> set[int] | None:
        """Simulate subject[start:stop]: the positions alive at stop, or None if a
        run succeeded at an index before stop (when anywhere allows that)."""
        for index in range(start, stop):
            self.budget.check()
            if anywhere and view.accepts(states, subject, index):
                return None
            if not states:
                return states
            states = view.step(states, subject, index)
            if last_start is not None and index >= last_start:
                states.discard(self.automaton.search_scan)
        return states

    def _loop_text(self, view: _View, position: int) -> str:
        loops = self.automaton.positions[position].loops
        text = loops[0] if loops else self.automaton.positions[position].text
        return self._scoped(view, text)

    def _innermost_loop(self, position: int) -> str:
        loops = self.automaton.positions[position].loops
        return loops[-1] if loops else self.automaton.positions[position].text

    def _scoped(self, view: _View, where: str) -> str:
        if view.scope == TOP_SCOPE:
            return where
        return f"{where} inside {self.automaton.scopes[view.scope].text}"

    def _note(self, message: str) -> None:
        if message not in self.notes:
            self.notes.append(message)
