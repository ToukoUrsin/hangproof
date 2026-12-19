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

The product search (views.py) assumes every assertion passes. So each
candidate goes to attacks.py, which spells it, finds a prefix and suffix that
make the match fail and counts the automaton's runs on prefix + pump * n with
assertions evaluated exactly: a pump whose run count does not grow faster
than the string is dropped, and the polynomial degree is capped by the
measured growth. This module only searches and ranks.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass

from . import syntax
from .attacks import AttackBuilder
from .syntax import Alt, Atomic, Conditional, Group, Look, Repeat, Seq
from .model import Pump
from .nfa import NFA, SEARCH_SCAN, START, TOP_SCOPE, Budget, BudgetExceeded, build
from .views import View, components, shortest_path

__all__ = ["Analysis", "analyse", "MODES", "BUDGET_EXCEEDED", "TIME_SAFETY_NET"]

MODES = ("search", "match", "fullmatch")
# Calibrated on the development set (data/regexes.json), 413 regexes in all
# three modes: the heaviest (ddtrace's query-string obfuscation rule) needs
# 137,441 units, about a second on a 2.6 GHz core; the limit leaves twice that.
# A unit is one state explored or one character simulated.
DEFAULT_WORK_LIMIT = 300_000
TIME_SAFETY_NET_S = 10.0
BUDGET_EXCEEDED = "analysis budget exceeded"
TIME_SAFETY_NET = "analysis stopped by the time safety net"
MAX_PRODUCT_STATES = 100_000
MAX_LINK_SEARCH_STATES = 5_000
MAX_LINK_CANDIDATES = 8
MAX_CHAIN_WORDS = 12
MAX_CONFIRMED_CHAINS = 4   # confirmed polynomial chains ranked against each other
MAX_PUMPS = 8
NEAREST_LOOPS = 6           # successor loops each loop is linked with
STRAIGHT_NOTE = ("no repeat and no alternation: every start is matched in one way only, "
                 "so the time is linear in the input")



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
            work_limit: int = DEFAULT_WORK_LIMIT,
            time_cap_s: float = TIME_SAFETY_NET_S) -> Analysis:
    """Can re.<mode>(pattern, s, flags) backtrack super-linearly in len(s)?

    Raises syntax.InvalidPattern for anything re.compile rejects. Past
    work_limit units of work the analysis stops, keeps the pumps found so far
    and reports BUDGET_EXCEEDED as unsupported, so the pattern is not called
    safe; the verdict is the same on any machine. Past time_cap_s seconds it
    stops the same way but reports TIME_SAFETY_NET, the one outcome that
    depends on the machine.
    """
    if mode not in MODES:
        raise ValueError(f"mode must be one of {', '.join(MODES)}, not {mode!r}")
    budget = Budget(work_limit, time_cap_s)
    try:
        parsed = syntax.parse(pattern, flags)
    except RecursionError:
        return _unfinished((), (), (), BUDGET_EXCEEDED)
    if _straight(parsed.root):
        return Analysis((), parsed.unsupported, _unique(parsed.notes + (STRAIGHT_NOTE,)))
    finder = None
    try:
        automaton = build(parsed, mode == "search", budget)
        finder = _PumpFinder(automaton, mode, budget)
        finder.run()
    except (BudgetExceeded, RecursionError) as stop:
        found = finder.found() if finder else ()
        notes = parsed.notes + (finder.automaton.notes + tuple(finder.notes) if finder else ())
        reason = TIME_SAFETY_NET if stop.args == ("time",) else BUDGET_EXCEEDED
        return _unfinished(found, parsed.unsupported, notes, reason)
    notes = parsed.notes + automaton.notes + tuple(finder.notes)
    return Analysis(finder.found(), parsed.unsupported, _unique(notes))


def _straight(root) -> bool:
    """No repeat and no alternation anywhere: each start can then be matched
    in one way only, so no input can make the matcher backtrack."""
    stack = [root]
    while stack:
        node = stack.pop()
        if isinstance(node, (Repeat, Alt, Conditional)):
            return False
        if isinstance(node, Seq):
            stack.extend(node.parts)
        elif isinstance(node, (Group, Atomic, Look)):
            stack.append(node.body)
    return True


def _unfinished(pumps, unsupported, notes, reason: str) -> Analysis:
    if reason == TIME_SAFETY_NET:
        explanation = (f"{TIME_SAFETY_NET} ({TIME_SAFETY_NET_S:g} s): this machine was too "
                       f"slow to finish; pumps found so far are kept, but it is not called safe")
    else:
        explanation = (f"{BUDGET_EXCEEDED}: the pattern is too large or too nested to finish "
                       f"within the work limit; pumps found so far are kept, but it is not "
                       f"called safe")
    return Analysis(tuple(pumps), _unique(tuple(unsupported) + (reason,)),
                    _unique(tuple(notes) + (explanation,)))


def _chain_text(loops: list[str]) -> str:
    r"""Where a polynomial pump bites, for a reader: "re.search retrying at
    every start position, then \s+" rather than a list of loop states."""
    text = " then ".join(loops)
    if loops[0] == SEARCH_SCAN:
        text = text.replace(f"{SEARCH_SCAN} then ", f"{SEARCH_SCAN}, then ", 1)
    return text


def _unique(items) -> tuple:
    return tuple(dict.fromkeys(items))


def _steepest_first(pumps) -> tuple[Pump, ...]:
    ordered = sorted(pumps, key=lambda p: (p.kind != "exponential", -(p.degree or 0),
                                           len(p.pump), len(p.prefix)))
    kept = {}
    for pump in ordered:
        kept.setdefault((pump.kind, pump.where), pump)
    return tuple(kept.values())[:MAX_PUMPS]


class _PumpFinder:
    r"""Runs the EDA and IDA searches over every view and keeps what survives
    the growth check.

    Words found in the products are kept as one character set per step
    ("letters") and only spelled out by attacks.py: the products assume every
    assertion passes, and the right spelling is the one the assertions let
    through (a newline before a multiline ^, a non-word character before \b).
    """

    def __init__(self, automaton: NFA, mode: str, budget: Budget) -> None:
        self.automaton = automaton
        self.mode = mode
        self.budget = budget
        self.pumps: list[Pump] = []
        self.unconfirmed: list[Pump] = []
        self.notes: list[str] = []
        # A position where the whole match may end is a dead end for backtracking,
        # except under fullmatch, which must also reach the end of the string.
        self.top_dead = set() if mode == "fullmatch" else {
            x for x, paths in automaton.final.items() if paths.free}

    def run(self) -> None:
        views = []
        for scope in range(len(self.automaton.scopes)):
            self.budget.check()
            # a lookbehind body has a fixed width: it cannot loop, so holds no pump
            if self.automaton.scopes[scope].kind != "lookbehind":
                views.append(self._view(scope))
        self.attacks = AttackBuilder(self.automaton, self.mode, self.budget, views[TOP_SCOPE],
                                     self.notes)
        pair_graphs = [self._exponential(view) for view in views]
        if any(p.kind == "exponential" for p in self.pumps):
            return   # nothing polynomial can be steeper than a confirmed exponential pump
        for view, pairs in zip(views, pair_graphs):
            self._polynomial(view, pairs)

    def _view(self, scope: int) -> View:
        if scope == TOP_SCOPE:
            return View(self.automaton, scope, self.top_dead, self.automaton.final, self.budget)
        exits = self.automaton.scope_exit[scope]
        return View(self.automaton, scope, {x for x, p in exits.items() if p.free}, exits,
                    self.budget)

    def _starts(self, view: View) -> list[tuple[int, int]]:
        if view.scope == TOP_SCOPE:
            return [(START, START)]
        return [(y, y) for y in self.automaton.scope_entry[view.scope]
                if y in view.universe and y not in view.dead]

    # EDA

    def _exponential(self, view: View) -> dict:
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
        for members in components(graph, lambda s: [n for _, n, _ in graph[s]]):
            if len(self.pumps) >= MAX_PUMPS:
                break
            self.budget.check()
            cycle = self._eda_cycle(graph, set(members))
            # a cycle inside a lookahead body is reported by that body's own view
            if cycle is not None and cycle[0] in view.own:
                position, letters = cycle
                found = self.attacks.confirm(view, "exponential", None, position, letters,
                                             self._loop_text(view, position))
                if found is not None:
                    self._keep(view, position, *found)
        return graph

    def _eda_cycle(self, graph: dict, members: set) -> tuple[int, tuple[int, ...]] | None:
        """(q, letters): a word leads from q back to q along two different paths."""
        diagonal = [s for s in members if s[0] == s[1]]
        if not diagonal:
            return None

        def inside(state):
            return ((mask, nxt) for mask, nxt, _ in graph[state] if nxt in members)

        def path(source, goal):
            return shortest_path(source, goal, inside, len(members) + 1, self.budget)

        for state in diagonal:
            for mask, nxt, twin in graph[state]:
                if twin and nxt in members:
                    return state[0], (mask,) + path(nxt, state)
        apart = next((s for s in members if s[0] != s[1]), None)
        if apart is None:
            return None
        return diagonal[0][0], path(diagonal[0], apart) + path(apart, diagonal[0])

    # IDA

    def _polynomial(self, view: View, pairs: dict) -> None:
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
            if sum(fails for _, fails, _ in confirmed) >= MAX_CONFIRMED_CHAINS:
                break
            if self.attacks.scan_is_idle(loops[chain[0]], word):
                chain = chain[1:]
            if len(chain) < 2:
                continue
            start = holding[chain[0], chain[1]]
            where = _chain_text([self._innermost_loop(min(loops[i])) for i in chain])
            found = self.attacks.confirm(view, "polynomial", len(chain), start, word,
                                         self._scoped(view, where))
            if found is not None:
                confirmed.append((*found, start))
        if confirmed:
            # an attack that makes the match fail beats a steeper one that may not
            pump, fails, start = max(confirmed, key=lambda found: (
                found[1], found[0].degree,
                round(self.attacks.committed_growth(view, found[2], found[0])),
                -len(found[0].pump)))
            self._keep(view, start, pump, fails)

    def _keep(self, view: View, position: int, pump: Pump, fails: bool) -> None:
        """Pumps whose attack makes the match fail are confirmed; the others
        are kept (never called safe) but ranked after them, with the ending
        most likely to keep the matcher busy."""
        if fails:
            self.pumps.append(pump)
        else:
            self.unconfirmed.append(self.attacks.slow_attack(view, position, pump))

    def found(self) -> tuple[Pump, ...]:
        """Confirmed pumps steepest first, then the unconfirmed ones."""
        kept = {}
        for pump in _steepest_first(self.pumps) + _steepest_first(self.unconfirmed):
            kept.setdefault((pump.kind, pump.where), pump)
        return tuple(kept.values())[:MAX_PUMPS]

    def _loops(self, view: View) -> list[frozenset[int]]:
        """Components of live positions that can repeat, sources first."""
        def successors(x):
            return [e.target for e in view.moves.get(x, ())]

        live = [x for x in view.universe if x not in view.dead]
        found = []
        for component in reversed(components(live, successors)):
            self.budget.check()
            members = frozenset(component)
            if len(members) > 1 or members & set(successors(component[0])):
                found.append(members)
        return found

    def _links(self, view: View, loops: list, pairs: dict) -> dict[tuple[int, int], tuple]:
        """(i, j) -> letters of a word that loops in loops[i], leads into
        loops[j] and loops there, found in the triple product."""
        links = {}
        for i, j in self._ordered_pairs(view, loops):
            for p, r in self._link_candidates(loops[i], loops[j], pairs):
                self.budget.check()
                word = shortest_path((p, p, r), (p, r, r),
                                      lambda s: ((m, n) for m, n, _ in view.successors(s)),
                                      MAX_LINK_SEARCH_STATES, self.budget)
                if word:
                    links[i, j] = word
                    break
        return links

    def _ordered_pairs(self, view: View, loops: list) -> list[tuple[int, int]]:
        """Pairs of loops where the second is reachable from the first, each
        loop paired with its NEAREST_LOOPS nearest successors only: a chain of
        k loops is built from links between neighbours, and pairing every loop
        with every later one costs ~k^2 triple searches (a*a*...a* x 300)."""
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
                             if component_of.get(x, i) != i})[:NEAREST_LOOPS]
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

    def _chain(self, view: View, loops: list, links: dict, word: tuple, pairs: dict):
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

    def _link_holds(self, view: View, first, second, word: tuple, pairs: dict) -> int | None:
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

    def _loop_text(self, view: View, position: int) -> str:
        loops = self.automaton.positions[position].loops
        text = loops[0] if loops else self.automaton.positions[position].text
        return self._scoped(view, text)

    def _innermost_loop(self, position: int) -> str:
        loops = self.automaton.positions[position].loops
        return loops[-1] if loops else self.automaton.positions[position].text

    def _scoped(self, view: View, where: str) -> str:
        if view.scope == TOP_SCOPE:
            return where
        return f"{where} inside {self.automaton.scopes[view.scope].text}"

    def _note(self, message: str) -> None:
        if message not in self.notes:
            self.notes.append(message)
