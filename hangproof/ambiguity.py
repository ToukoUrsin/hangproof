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
MAX_ENDINGS = 48           # distinct states tried after the pumps
MAX_SPELLINGS = 8          # spellings of one pump word tried against the assertions
MAX_CONFIRMED_CHAINS = 4   # confirmed polynomial chains ranked against each other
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


def _shortest_path(source, goal, neighbours, limit: int) -> tuple[int, ...] | None:
    """Breadth-first search for the shortest word leading from source to goal,
    as one character set per step; neighbours(state) yields (character set,
    next state). None when goal is not found within limit states."""
    parents = {source: None}
    queue = deque([source])
    while queue:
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

    def committed_edges(self, x: int, subject: str, index: int) -> list[_Edge]:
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
    r"""Runs the EDA and IDA searches over every view and keeps what survives
    the growth check.

    Words found in the products are kept as one character set per step
    ("letters") and only spelled out at the end: the products assume every
    assertion passes, and the right spelling is the one the assertions let
    through (a newline before a multiline ^, a non-word character before \b).
    """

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
        self._ending_cache: dict[tuple, tuple[list[str], bool]] = {}
        self.killers = sorted(automaton.alphabet, key=lambda c: (c.isalnum(), c.isspace(), c == "\n"))
        self.preferred = list(dict.fromkeys(["\n", " "] + self.killers))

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
            # a cycle inside a lookahead body is reported by that body's own view
            if cycle is not None and cycle[0] in view.own:
                position, letters = cycle
                pump = self._confirm(view, "exponential", None, position, letters,
                                     self._loop_text(view, position))
                if pump is not None:
                    self.pumps.append(pump)
        return graph

    def _eda_cycle(self, graph: dict, members: set) -> tuple[int, tuple[int, ...]] | None:
        """(q, letters): a word leads from q back to q along two different paths."""
        diagonal = [s for s in members if s[0] == s[1]]
        if not diagonal:
            return None

        def inside(state):
            return ((mask, nxt) for mask, nxt, _ in graph[state] if nxt in members)

        def path(source, goal):
            return _shortest_path(source, goal, inside, len(members) + 1)

        for state in diagonal:
            for mask, nxt, twin in graph[state]:
                if twin and nxt in members:
                    return state[0], (mask,) + path(nxt, state)
        apart = next((s for s in members if s[0] != s[1]), None)
        if apart is None:
            return None
        return diagonal[0][0], path(diagonal[0], apart) + path(apart, diagonal[0])

    # IDA

    def _polynomial(self, view: _View, pairs: dict) -> None:
        """Rank chains of loops linked by one pump word, longest first, and
        report the first that survives the growth check with its degree (the
        number of loops in it). Trying further chains matters: the longest
        one on paper can be blocked by an assertion while a shorter one is not."""
        loops = self._loops(view)
        links = self._links(view, loops, pairs)
        if not links:
            return
        words = list(dict.fromkeys(links.values()))
        if len(words) > 1:
            words.append(tuple(mask for word in words for mask in word))
        candidates = []
        for word in words[:MAX_CHAIN_WORDS]:
            found = self._chain(view, loops, links, word, pairs)
            if found:
                candidates.append((*found, word))
        candidates.sort(key=lambda c: (-len(c[0]), len(c[2])))
        confirmed = []
        for chain, holding, word in candidates:
            if len(confirmed) >= MAX_CONFIRMED_CHAINS:
                break
            if self._scan_is_idle(loops[chain[0]], word):
                chain = chain[1:]
            if len(chain) < 2:
                continue
            start = holding[chain[0], chain[1]]
            where = " then ".join(self._innermost_loop(min(loops[i])) for i in chain)
            pump = self._confirm(view, "polynomial", len(chain), start, word,
                                 self._scoped(view, where))
            if pump is not None:
                confirmed.append((pump, start))
        if confirmed:
            self.pumps.append(max(confirmed, key=lambda found: (
                found[0].degree, round(self._committed_growth(view, found[1], found[0])),
                -len(found[0].pump)))[0])

    def _committed_growth(self, view: _View, position: int, pump: Pump) -> float:
        """Growth with atomic groups leaving only when they cannot go on (what
        a possessive repeat does). Not an upper bound, so it never drops a
        pump; it only ranks confirmed ones: a pump that grows only because the
        count lets an atomic group exit everywhere is a weak attack."""
        return self._growth(view, position, pump.prefix, pump.pump, commit=True)

    def _scan_is_idle(self, component: frozenset, word: tuple[int, ...]) -> bool:
        """Whether the search scan adds no degree to this chain.

        re.search moves to the next start only when the current one fails, so
        the scan costs a factor n only if the starts inside the pumps are
        reached. They are not if, whatever comes before the pumps (every lead,
        see _leads), however the pump is spelled and whatever follows it
        (every ending, see _endings), the match succeeds at a start before
        the pumps. Decided only when leads and endings are complete and
        simulation is exact, since a simulated match must then be a real one.
        """
        scan = self.automaton.search_scan
        leads, complete = self._leads()
        if scan not in component or not complete or not self.automaton.exact:
            return False
        for spelling in self._spellings(word):
            for lead in leads:
                body = lead + spelling * 3
                alive = self._run(self.top_view, {START}, body + "\x00", 0, len(body), True,
                                  last_start=len(lead))
                if alive is None:
                    continue   # the first starts succeed within the pumps already
                endings, complete_endings = self._endings(self.top_view, alive, body)
                if not complete_endings or not all(
                        self._succeeds_from(self.top_view, alive, body, ending)
                        for ending in endings):
                    return False
        self._note(f"re.search succeeds before reaching {self._spell(word)!r} * n whatever "
                   f"surrounds it, so trying later starts adds nothing")
        return True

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

    def _links(self, view: _View, loops: list, pairs: dict) -> dict[tuple[int, int], tuple]:
        """(i, j) -> letters of a word that loops in loops[i], leads into
        loops[j] and loops there, found in the triple product."""
        links = {}
        for i, j in self._ordered_pairs(view, loops):
            for p, r in self._link_candidates(loops[i], loops[j], pairs):
                self.budget.check()
                word = _shortest_path((p, p, r), (p, r, r),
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

    def _chain(self, view: _View, loops: list, links: dict, word: tuple, pairs: dict):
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

    def _link_holds(self, view: _View, first, second, word: tuple, pairs: dict) -> int | None:
        """A position p of first such that word loops at p, leads from p to some
        r of second and loops at r, all three runs reading it together."""
        for p, r in self._link_candidates(first, second, pairs):
            states = {(p, p, r)}
            for mask in word:
                self.budget.check()
                states = {nxt for s in states for _, nxt, _ in view.successors(s, mask)}
            if (p, r, r) in states:
                return p
        return None

    # Reporting

    def _confirm(self, view: _View, kind: str, degree: int | None, position: int,
                 word: tuple[int, ...], where: str) -> Pump | None:
        """The candidate as a Pump if a prefix reaches it and the growth check
        confirms it under some spelling of the word. A spelling with a prefix
        and suffix that make the match fail is preferred; the degree claimed
        is the smaller of the chain length and the measured growth."""
        prefix = self._prefix(view.scope, position)
        if prefix is None:
            return None
        unconfirmed = None
        for spelling in self._spellings(word):
            attack = self._failing_attack(view, position, prefix, spelling)
            growth = self._growth(view, position, attack[0] if attack else prefix, spelling)
            claimed = degree if kind == "exponential" else min(degree, round(growth))
            if growth < SUPERLINEAR or (kind == "polynomial" and claimed < 2):
                continue
            if attack is not None:
                return Pump(kind, claimed, attack[0], spelling, attack[1], where)
            if unconfirmed is None:
                lead_prefix, ending = self._likeliest_slow_attack(view, position, prefix, spelling)
                unconfirmed = Pump(kind, claimed, lead_prefix, spelling, ending, where)
        if unconfirmed is not None:
            self._note(f"no prefix and suffix make the match fail around {unconfirmed.pump!r} "
                       f"* n in the model; the matcher may succeed before backtracking "
                       f"through every parse")
            return unconfirmed
        self._note(f"dropped the pump {self._spell(word)!r} at {where}: with assertions "
                   f"evaluated, the work grows only linearly however it is spelled")
        return None

    def _spell(self, word: tuple[int, ...], prefer: str | None = None) -> str:
        """One character per letter: prefer where the letter allows it, else
        the most readable one."""
        bit = self.automaton.bit(prefer) if prefer else 0
        return "".join(prefer if mask & bit else self.automaton.char(mask) for mask in word)

    def _spellings(self, word: tuple[int, ...]) -> list[str]:
        """The readable spelling, then spellings that favour a newline, a space
        and the other non-word characters: what assertions look at."""
        spellings = [self._spell(word)]
        for prefer in self.preferred:
            if len(spellings) >= MAX_SPELLINGS:
                break
            spelling = self._spell(word, prefer)
            if spelling not in spellings:
                spellings.append(spelling)
        return spellings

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

        path = _shortest_path(START, target, neighbours, len(positions) + 1)
        return None if path is None else self._spell(path)

    def _failing_attack(self, view: _View, position: int, prefix: str,
                        word: str) -> tuple[str, str] | None:
        r"""(prefix, suffix) such that no run succeeds on prefix + word * n + suffix,
        so the matcher has to backtrack through every parse before giving up.

        Under re.search what stands before the pumps matters as much as what
        follows them: in ^\s+|\s+$ the first alternative succeeds at once on
        "   x" but fails on "x   x". So every lead (see _leads) is tried in
        front of the prefix; the search scan lets a run reach the pump after
        any lead. Endings may need more than one character: after .*$ a
        lone newline lets $ match, a newline and one more character does not."""
        leads = self._leads()[0] if view.scope == TOP_SCOPE else [""]
        for lead in leads:
            body = lead + prefix + word * 3
            alive = self._alive_after(view, position, lead + prefix, body)
            if alive is None:
                continue
            for ending in self._endings(view, alive, body)[0]:
                if not self._succeeds_from(view, alive, body, ending):
                    return lead + prefix, ending
        return None

    def _likeliest_slow_attack(self, view: _View, position: int, prefix: str,
                               word: str) -> tuple[str, str]:
        r"""When every ending lets the match succeed, the matcher still hangs if
        it meets the success late: choose the ending with the most runs per
        successful run (counted with assertions evaluated), so that the
        successes are a small part of what has to be tried first. For
        ^([\s\S]*?)([^/]+?|)/*$ an ending "/a" leaves almost no split that
        succeeds, where "!" lets every split succeed at once."""
        alive = self._alive_after(view, position, prefix, prefix + word * 3)
        endings = self._endings(view, alive, prefix + word * 3)[0] if alive is not None else [""]
        # one ending per state is enough to decide failure, not to rank: "a"
        # and "/a" leave the same positions alive but kill different runs
        singles = [e for e in endings if len(e) == 1]
        endings = list(dict.fromkeys(endings + [a + b for a in singles for b in singles]))
        body = prefix + word * GROWTH_PUMPS
        scored = []
        for ending in endings:
            total, succeeded = self._work(view, position, prefix, body + ending)
            scored.append((total / (1 + succeeded), -len(ending), ending))
        return prefix, max(scored)[2]

    def _leads(self) -> tuple[list[str], bool]:
        """Short strings that put re.search in every distinct state it can be in
        before the pumps begin, without having succeeded yet; and whether that
        list is complete. Without the scan (match, fullmatch) nothing may
        precede the pattern's own prefix, so the only lead is the empty one."""
        if self._lead_cache is None:
            if self.automaton.search_scan is None:
                self._lead_cache = [""], False
            else:
                start = frozenset({START})
                self._lead_cache = self._distinct_extensions(self.top_view, start, "", MAX_LEADS)
        return self._lead_cache

    def _endings(self, view: _View, alive: set[int], before: str) -> tuple[list[str], bool]:
        """Short strings to put after before (the text so far), one per
        distinct state the matcher can be left in, and whether that list is
        complete. They depend only on the positions alive and on what
        assertions can see of before, so they are computed once per state."""
        context = before[-self.automaton.history:]
        key = (view.scope, frozenset(alive), self._look_back(context))
        if key not in self._ending_cache:
            self._ending_cache[key] = self._distinct_extensions(view, frozenset(alive), context,
                                                                MAX_ENDINGS)
        return self._ending_cache[key]

    def _distinct_extensions(self, view: _View, alive: frozenset, context: str,
                             limit: int) -> tuple[list[str], bool]:
        """Breadth-first over strings read from the positions alive, after the
        text context ("" at the start of the subject), keeping one string per
        state: the positions left alive and what assertions at the next index
        can see of the text. Strings after which a run has already succeeded
        are skipped: nothing appended can undo a success."""
        found, seen, frontier = [], set(), deque([""])
        while frontier and len(found) < limit:
            extra = frontier.popleft()
            text = context + extra
            # a sentinel after the text keeps $ and \Z from seeing an end there
            states = self._run(view, set(alive), text + "\x00", len(context), len(text),
                               self._anywhere(view))
            if states is None:
                continue
            key = (frozenset(states), self._look_back(text))
            if key in seen:
                continue
            seen.add(key)
            found.append(extra)
            frontier.extend(extra + ch for ch in self.killers)
        return found, not frontier

    def _look_back(self, text: str) -> tuple | str | None:
        r"""What assertions at the end of text can see of it: for \b, \B and a
        multiline ^, whether the last character is a word character or a
        newline; with lookbehinds, the last characters they read."""
        if not text:
            return None
        if self.automaton.history > 1:
            return text[-self.automaton.history:]
        return syntax.is_word_char(text[-1], self.automaton.ascii_only), text[-1] == "\n"

    def _anywhere(self, view: _View) -> bool:
        """Can a run succeed before the end of the subject? Not for the whole
        pattern under fullmatch."""
        return view.scope != TOP_SCOPE or self.mode != "fullmatch"

    def _alive_after(self, view: _View, position: int, prefix: str,
                     body: str) -> set[int] | None:
        """Positions alive once body is read, or None if a run already succeeded."""
        runs, start = self._runs_from(view, position, prefix)
        # a sentinel after the body keeps $ and \Z from seeing an end there
        return self._run(view, set(runs), body + "\x00", start, len(body), self._anywhere(view))

    def _succeeds_from(self, view: _View, alive: set[int], before: str, ending: str) -> bool:
        """Does a run alive after before succeed once ending is read?"""
        context = before[-self.automaton.history:]
        text = context + ending
        states = self._run(view, set(alive), text, len(context), len(text), self._anywhere(view))
        return states is None or view.accepts(states, text, len(text))

    def _runs_from(self, view: _View, position: int, prefix: str) -> tuple[dict[int, int], int]:
        """Where the matcher stands when the pump begins: the whole match starts
        at index 0; a sub-search starts at the pump's position after prefix."""
        if view.scope == TOP_SCOPE:
            return {START: 1}, 0
        return {position: 1}, len(prefix)

    def _growth(self, view: _View, position: int, prefix: str, word: str,
                commit: bool = False) -> float:
        """log2 of how much the automaton's run count grows when the number of
        pumps doubles. Runs of the automaton include every path the matcher
        can take, so a pump whose count stays linear here cannot hang it."""
        small = self._work(view, position, prefix, prefix + word * GROWTH_PUMPS, commit)[0]
        large = self._work(view, position, prefix, prefix + word * (2 * GROWTH_PUMPS), commit)[0]
        return math.log2(large / small) if small else 0.0

    def _work(self, view: _View, position: int, prefix: str, subject: str,
              commit: bool = False) -> tuple[int, int]:
        """Runs of the automaton on subject summed over every index, and how
        many of them succeed (with assertions evaluated). With commit, a run
        inside an atomic group leaves it only where it cannot go on inside."""
        counts, start = self._runs_from(view, position, prefix)
        total = succeeded = 0
        anywhere = self._anywhere(view)
        for index in range(start, len(subject)):
            self.budget.check()
            bit = self.automaton.bit(subject[index])
            following = {}
            for x, runs in counts.items():
                edges = view.edges[x]
                if commit and view.group[x] is not None:
                    edges = view.committed_edges(x, subject, index)
                for edge in edges:
                    if edge.mask & bit:
                        parses = view.parses(edge, subject, index)
                        if parses:
                            following[edge.target] = following.get(edge.target, 0) + runs * parses
            counts = following
            total += sum(counts.values())
            if anywhere or index + 1 == len(subject):
                succeeded += sum(runs for x, runs in counts.items() if x in view.accepting
                                 and self.automaton.parses(view.accepting[x], subject, index + 1))
        return total, succeeded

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
