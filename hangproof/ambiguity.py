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
success, so a pump may not cycle through a position where the match may end
(the spike's finding 3): there, the next failure backtracks into ending.
Paths may cross such positions on the way to a pump, though, since the
matcher tries its other options first (a(?:a+a+b|) explores a+a+b before the
empty branch). re.fullmatch succeeds only at the end of the string. re.search
also tries every start position, which the automaton models as a scan loop in
front of the pattern; a loop in an atomic group or lookahead that reads the
rest of a run costs n at each start too, even when its body then succeeds.

The search for exponential pumps gets half of the work limit, so that a
pattern whose pair product is huge (a*a*...a* x 300) still gets its
polynomial verdict.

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
# A unit is about a microsecond of work on a 2.6 GHz core: one edge looked
# at, a few for one successor tuple built (views.py, attacks.py). Calibrated on
# the development set (data/regexes.json), 413 regexes in all three modes: the
# heaviest (ddtrace's query-string obfuscation rule) needs 2,158,610 units
# (0.8 s); at the limit an analysis stops after about 2 s on such a core.
DEFAULT_WORK_LIMIT = 3_500_000
TIME_SAFETY_NET_S = 10.0
BUDGET_EXCEEDED = "analysis budget exceeded"
TIME_SAFETY_NET = "analysis stopped by the time safety net"
MAX_PRODUCT_STATES = 20_000
MAX_LINK_SEARCH_STATES = 5_000
MAX_LINK_CANDIDATES = 8
MAX_CHAIN_WORDS = 12
MAX_CONFIRMED_CHAINS = 4   # confirmed polynomial chains ranked against each other
MAX_PUMPS = 8
EDA_SHARE = 0.5             # part of the work limit the exponential search may use
QUICK_WORD_LENGTH = 2       # link words tried run by run before the triple product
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
    kept = (f"the {len(pumps)} pump(s) found so far are kept" if pumps
            else "no pump was found before it stopped")
    if reason == TIME_SAFETY_NET:
        explanation = (f"{TIME_SAFETY_NET} ({TIME_SAFETY_NET_S:g} s): this machine was too "
                       f"slow to finish; {kept}, and the pattern is not called safe")
    else:
        explanation = (f"{BUDGET_EXCEEDED}: the pattern is too large or too nested to finish "
                       f"within the work limit; {kept}, and the pattern is not called safe")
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
        pair_graphs = self._exponential_within_share(views)
        if any(p.kind == "exponential" for p in self.pumps):
            return   # nothing polynomial can be steeper than a confirmed exponential pump
        for view, pairs in zip(views, pair_graphs):
            self._polynomial(view, pairs)
        if None in pair_graphs:
            if not self.pumps and not self.unconfirmed:
                raise BudgetExceeded("work")   # no pump, and the search was not finished
            self._note("the search for exponential pumps ran out of its share of the work "
                       "limit; a steeper pump than the one reported may exist")

    def _exponential_within_share(self, views: list[View]) -> list[dict | None]:
        """The pair graphs of the EDA search, which gets EDA_SHARE of the work
        left: for patterns like a*a*...a* (x 300) the pair product is huge and
        holds no EDA, while the IDA search still finds the polynomial pump.
        None for the views it did not finish."""
        graphs: list[dict | None] = [None] * len(views)
        try:
            with self.budget.portion(EDA_SHARE):
                for index, view in enumerate(views):
                    graph, complete = self._exponential(view)
                    graphs[index] = graph if complete else None
        except BudgetExceeded as stop:
            if stop.args != ("work",) or self.budget.exhausted():
                raise
        return graphs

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

    def _exponential(self, view: View) -> tuple[dict, bool]:
        """Explore the pair product from the view's entry and report one pump
        per strongly connected component that holds an EDA cycle; also say
        whether the exploration was complete. Past MAX_PRODUCT_STATES pairs
        it stops but still looks for cycles among the pairs it explored: a
        cycle found there is a real one, and the exponential case is the one
        worth finding first."""
        scan = self.automaton.search_scan
        graph, queue = {}, deque(self._starts(view))
        seen = set(queue)
        while queue and len(graph) < MAX_PRODUCT_STATES:
            self.budget.check()
            state = queue.popleft()
            # The scan is never re-entered, so no pair holding it lies on a
            # cycle with a diagonal pair; with it, a long literal would square
            # the pair space for nothing.
            graph[state] = [step for step in view.successors(state, through_dead=True)
                            if scan not in step[1] and self._worth_exploring(view, state, step[1])]
            for _, nxt, _ in graph[state]:
                if nxt not in seen:
                    seen.add(nxt)
                    queue.append(nxt)
        complete = not queue
        if not complete:
            graph = {state: [step for step in steps if step[1] in graph]
                     for state, steps in graph.items()}
        cycles = self._without_dead_ends(view, graph)
        for members in components(cycles, lambda s: [n for _, n, _ in cycles[s]], self.budget):
            if len(self.pumps) >= MAX_PUMPS:
                break
            self.budget.check()
            cycle = self._eda_cycle(cycles, set(members))
            # a cycle inside a lookahead body is reported by that body's own view
            if cycle is not None and cycle[0] in view.own:
                position, letters = cycle
                found = self.attacks.confirm(view, "exponential", None, position, letters,
                                             self._loop_text(view, position))
                if found is not None:
                    self._keep(view, position, *found)
        return graph, complete

    @staticmethod
    def _worth_exploring(view: View, state: tuple, step: tuple) -> bool:
        """A pair that stands on a position where the match may end only
        matters as the common prefix of both runs, on the way to a pump
        behind it: off the diagonal it could only lead into more dead ends,
        and in (?:a|b)* x 40 that is most of a huge product."""
        if not any(x in view.dead for x in step):
            return True
        return len(set(step)) == 1 and len(set(state)) == 1

    @staticmethod
    def _without_dead_ends(view: View, graph: dict) -> dict:
        """The pair graph without positions where the match may end. Paths may
        cross them (the matcher tries its other options there before ending:
        a(?:(a+)+b|) explores (a+)+b before the empty branch), but a pump may
        not cycle through them: there the next failure ends the match. Nor
        through a conditional, whose branch depends on the input."""
        def live(state):
            return not any(x in view.dead or x in view.nfa.conditional for x in state)
        return {state: [step for step in steps if live(step[1])]
                for state, steps in graph.items() if live(state)}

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
            # a loop no string can reach (a* behind a \b that a word character
            # before it never passes) cannot start the chain; the rest still can
            while len(chain) >= 2 and not self.attacks.reachable(view.scope,
                                                                 holding[chain[0], chain[1]]):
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
        """Steepest first: every exponential pump before any polynomial one,
        and within a kind and degree, confirmed pumps (whose attack makes the
        match fail) before unconfirmed ones."""
        confirmed = {id(pump) for pump in self.pumps}
        ordered = sorted(self.pumps + self.unconfirmed, key=lambda p: (
            p.kind != "exponential", -(p.degree or 0), id(p) not in confirmed,
            len(p.pump), len(p.prefix)))
        kept = {}
        for pump in ordered:
            kept.setdefault((pump.kind, pump.where), pump)
        return tuple(kept.values())[:MAX_PUMPS]

    def _loops(self, view: View) -> list[frozenset[int]]:
        """Components of live positions that can repeat, sources first."""
        def successors(x):
            return [e.target for e in view.moves.get(x, ())]

        live = [x for x in view.universe if x not in view.dead]
        found = []
        for component in reversed(components(live, successors, self.budget)):
            self.budget.check()
            members = frozenset(component)
            loops = len(members) > 1 or members & set(successors(component[0]))
            # a loop through a conditional repeats whichever branch the input
            # picks; it is reported as unsupported, never as a pump
            if loops and not members & self.automaton.conditional:
                found.append(members)
        return found

    def _links(self, view: View, loops: list, pairs: dict) -> dict[tuple[int, int], tuple]:
        """(i, j) -> letters of a word that loops in loops[i], leads into
        loops[j] and loops there, found in the triple product."""
        links = {}
        for i, j in self._ordered_pairs(view, loops):
            for p, r in self._link_candidates(loops[i], loops[j], pairs):
                self.budget.check()
                # the scan reads anything and stays put, so a run on it adds
                # nothing to the search: two runs are enough
                source, goal = ((p, r), (r, r)) if p == self.automaton.search_scan \
                    else ((p, p, r), (p, r, r))
                word = self._quick_link_word(view, p, r) or shortest_path(
                    source, goal, lambda s: ((m, n) for m, n, _ in view.successors(s)),
                    MAX_LINK_SEARCH_STATES, self.budget)
                if word:
                    links[i, j] = word
                    break
        return links

    def _quick_link_word(self, view: View, p: int, r: int) -> tuple[int, ...] | None:
        """A short link word found run by run instead of in the triple product.

        Outside atomic groups the three runs move independently once the word
        is fixed, so a word links p to r when, read from p, it can end on p
        and on r, and read from r it can end on r: three single-run
        simulations instead of a product whose size is the cube of the
        positions (the a*a*...a* case)."""
        if not view.independent:
            return None
        # every single character that links, not just the first: the letter
        # must keep them all, or the attack is spelled with one that another
        # alternative matches at once ([ab]|[a-c]*?b and "a" versus "c")
        single = 0
        for ch in self.attacks.killers:
            if self._links_run_by_run(view, p, r, ch):
                single |= self.automaton.bit(ch)
        if single:
            return (single,)
        words = [""]
        for _ in range(QUICK_WORD_LENGTH):
            words = [word + ch for word in words for ch in self.attacks.killers]
            for word in words:
                if len(word) > 1 and self._links_run_by_run(view, p, r, word):
                    return self._widened(view, p, r, word)
        return None

    def _widened(self, view: View, p: int, r: int, word: str) -> tuple[int, ...]:
        r"""word's letters, each widened to every character that keeps the link
        with the others fixed: "<!" links like "<\n" in <[^>]+?>, and only the
        newline escapes the other alternative [^<>\s]+."""
        letters = []
        for index in range(len(word)):
            letter = 0
            for ch in self.attacks.killers:
                if self._links_run_by_run(view, p, r, word[:index] + ch + word[index + 1:]):
                    letter |= self.automaton.bit(ch)
            letters.append(letter)
        return tuple(letters)

    def _links_run_by_run(self, view: View, p: int, r: int, word: str) -> bool:
        from_p = view.reach({p}, word)
        return p in from_p and r in from_p and r in view.reach({r}, word)

    def _ordered_pairs(self, view: View, loops: list) -> list[tuple[int, int]]:
        """Pairs of loops where the second is reachable from the first, each
        loop paired with its NEAREST_LOOPS nearest successors only: a chain of
        k loops is built from links between neighbours, and pairing every loop
        with every later one costs ~k^2 triple searches (a*a*...a* x 300).

        The nearest successors of every component come from those of its
        successor components, sinks first, so the whole costs one pass over
        the edges instead of one search per loop."""
        loop_of = {x: i for i, members in enumerate(loops) for x in members}
        live = [x for x in view.universe if x not in view.dead]
        nearest: dict[int, list[int]] = {}   # first member of a component -> loop indices
        pairs = []
        for component in components(live, lambda x: [e.target for e in view.moves.get(x, ())],
                                    self.budget):
            members = set(component)
            reachable = set()
            for x in component:
                self.budget.spend(1 + len(view.moves.get(x, ())))
                for edge in view.moves.get(x, ()):
                    if edge.target not in members:
                        reachable.update(nearest[edge.target])
                        if edge.target in loop_of:
                            reachable.add(loop_of[edge.target])
            closest = sorted(reachable)[:NEAREST_LOOPS]
            for x in component:
                nearest[x] = closest
            if component[0] in loop_of:
                pairs += [(loop_of[component[0]], j) for j in closest]
        return sorted(set(pairs) | self._scan_pairs(view, loops, loop_of))

    def _scan_pairs(self, view: View, loops: list, loop_of: dict) -> set[tuple[int, int]]:
        """The search scan paired with every loop it reaches, not only the
        nearest: re.search retrying at every start adds a degree to any of
        them, and the one that matters may be far down another branch."""
        scan = self.automaton.search_scan
        if scan not in loop_of:
            return set()
        seen, queue = {scan}, deque([scan])
        while queue:
            x = queue.popleft()
            self.budget.spend(1 + len(view.moves.get(x, ())))
            for edge in view.moves.get(x, ()):
                if edge.target not in seen:
                    seen.add(edge.target)
                    queue.append(edge.target)
        start = loop_of[scan]
        return {(start, loop_of[x]) for x in seen if x in loop_of and loop_of[x] != start}

    def _link_candidates(self, first: frozenset, second: frozenset, pairs: dict):
        """Pairs of positions (p in first, r in second) that two runs can occupy
        at once; only those can be linked. The scan is beside every position
        (pairs leave it out, see _exponential)."""
        found = 0
        for p in sorted(first):
            for r in sorted(second):
                if pairs is None or (p, r) in pairs or p == self.automaton.search_scan:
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
        if view.independent:   # see _quick_link_word
            spelled = self.attacks.spell(word)
            return next((p for p, r in self._link_candidates(first, second, pairs)
                         if self._links_run_by_run(view, p, r, spelled)), None)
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
