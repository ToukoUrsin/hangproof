r"""Find pumps: strings whose repetition makes CPython's backtracking matcher do
exponential or polynomial work, with a prefix that reaches them and a suffix
that makes the match fail, so that the matcher has to try every parse.
See docs/DESIGN.md, "views.py and ambiguity.py: finding pumps (EDA and IDA)".

Method: Weideman, van der Merwe, Berglund and Watson, "Analyzing matching time
behavior of backtracking regular expression matchers by using ambiguity of
NFA" (CIAA 2016), applied to the automaton of nfa.py. Its two criteria are
the classical ones for the degree of ambiguity of an automaton (Weber and
Seidl, "On the degree of ambiguity of finite automata", TCS 88, 1991;
Allauzen, Mohri and Rastogi, "General algorithms for testing the ambiguity
of finite automata", DLT 2008):

* EDA, exponential: in the product of the automaton with itself, a pair (q, q)
  lies on one cycle with a pair (p, r), p != r, or the cycle takes an edge
  with two parses. The string w read round the cycle leads from q back to q
  in two ways, so w * n has 2^n parses, and a failing match tries them all.
* IDA, polynomial: loops C1 ... Ck and one string w that loops in Ci, leads
  from Ci to Ci+1 and loops in Ci+1 (a path in the triple product). w * n can
  be split between the k loops in ~n^(k-1) ways, each tried at cost ~n.

Algorithm, in plain words: explore the pair product from the start, group
it into strongly connected components (Tarjan, graphs.py) and look in each
for a cycle through the diagonal and off it (EDA); then find the loops of the
automaton, link loops by a word read in the triple product, and take the
longest chain of links a single word holds (IDA). Each candidate is handed to
attacks.py to be spelled and checked. With no pump, a fixed input with too
many parses is looked for (FINITE). When the exact automaton is too large
for the work limit, counted repeats are analysed again as loops (the coarse
try), and a pattern with no loop but the search scan skips both searches.

Dead ends follow the matcher: re.match and re.search stop at the first
success, so a pump may not cycle through a position where the match may end:
there, the next failure backtracks into ending. Paths may cross such
positions on the way to a pump, though, since the matcher tries its other
options first (a(?:a+a+b|) explores a+a+b before the empty branch).
re.fullmatch succeeds only at the end of the string. re.search also tries
every start position, which the automaton models as a scan loop in front of
the pattern; a loop in an atomic group or lookahead that reads the rest of a
run costs n at each start too, even when its body then succeeds.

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

import itertools
import math
from collections import deque
from dataclasses import dataclass, replace
from typing import NamedTuple

from . import syntax
from .attacks import AttackBuilder, Confirmed
from .budget import Budget, BudgetExceeded
from .graphs import components, shortest_path
from .model import EXPONENTIAL, MODES, POLYNOMIAL, Pump
from .nfa import LOOKBEHIND, NFA, SEARCH_SCAN, START, TOP_SCOPE, build
from .notes import Notes
from .syntax import Alt, Atomic, Conditional, Group, Look, Repeat, Seq
from .views import View
from .why import explain

__all__ = ["Analysis", "analyse", "MODES", "BUDGET_EXCEEDED", "TIME_SAFETY_NET"]

# A unit is about a microsecond of work on a 2.6 GHz core: one edge looked
# at, a few for one successor tuple built (views.py, attacks.py). Calibrated on
# the development set (data/regexes.json), 413 regexes in all three modes: the
# heaviest (ddtrace's query-string obfuscation rule) needs 2,158,610 units
# (0.8 s); at the limit an analysis stops after about 2 s on such a core.
DEFAULT_WORK_LIMIT = 3_500_000
# The coarse second try (see _coarse_analysis) gets this share of the work
# limit again: worst case, an analysis does 1.5 times the limit's work.
COARSE_SHARE = 0.5
COARSE_NOTE = ("the exact automaton was too large for the work limit, so every counted "
               "repeat x{m,n} was analysed as a loop: the pump reported may stop growing at "
               "the pattern's bounds, which only a measurement shows")
TIME_SAFETY_NET_S = 10.0
BUDGET_EXCEEDED = "analysis budget exceeded"
TIME_SAFETY_NET = "analysis stopped by the time safety net"
MAX_PRODUCT_STATES = 20_000    # pairs the EDA search explores before it looks at what it has
MAX_LINK_SEARCH_STATES = 5_000 # triples one link search may visit
MAX_LINK_CANDIDATES = 8        # position pairs tried per pair of loops
MAX_CHAIN_WORDS = 12           # link words whose chains are compared
MAX_CONFIRMED_CHAINS = 4       # confirmed polynomial chains ranked against each other
MAX_PUMPS = 8                  # pumps reported; the proof measures the first few only
MAX_CYCLES_TRIED = 8           # cycles of one component confirmed before giving up on it
CYCLE_DETOURS = 2              # off-diagonal pairs tried as the turning point of a cycle
EDA_SHARE = 0.5             # part of the work limit the exponential search may use
MAX_SPANNING_WORDS = 3     # two-character link words kept beside a one-letter link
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
    except syntax.NestingTooDeep as deep:
        return Analysis((), (str(deep),), ())
    except RecursionError:
        return _unfinished((), (), (), BUDGET_EXCEEDED)
    if _straight(parsed.root):
        notes = Notes(parsed.notes)
        notes.add(STRAIGHT_NOTE)
        return Analysis((), parsed.unsupported, notes.as_tuple())
    automaton = finder = None
    try:
        automaton = build(parsed, mode == "search", budget)
        finder = _PumpFinder(automaton, mode, budget)
        finder.run()
    except (BudgetExceeded, RecursionError) as stop:
        reason = TIME_SAFETY_NET if stop.args == ("time",) else BUDGET_EXCEEDED
        found = finder.found() if finder else ()
        if not found and reason == BUDGET_EXCEEDED:
            coarse = _coarse_analysis(parsed, mode, Budget(int(work_limit * COARSE_SHARE),
                                                           budget.seconds_left()))
            if coarse is not None:
                return coarse
        return _unfinished(found, parsed.unsupported, _notes_of(parsed, automaton, finder),
                           reason)
    return Analysis(finder.found(), parsed.unsupported, _notes_of(parsed, automaton, finder))


def _coarse_analysis(parsed, mode: str, budget: Budget) -> Analysis | None:
    """A second try when the exact automaton ran out of the work limit with
    nothing found: every counted repeat becomes a loop (see nfa.build), so
    (.*a){20} is analysed as (.*a)+ and ((a{0,9}){0,9}){0,9}b as ((a*)*)*b.
    That automaton has at least the same parses, so a pump in it may grow
    only up to the bounds in the real pattern: it is reported as found in the
    coarser model, for the prover to measure. If it finds nothing either,
    the caller still reports the budget exceeded; nothing is called safe on
    the coarse model."""
    try:
        automaton = build(parsed, mode == "search", budget, coarse=True)
        finder = _PumpFinder(automaton, mode, budget)
        finder.run()
    except (BudgetExceeded, RecursionError):
        return None
    found = finder.found()
    if not found:
        return None
    notes = Notes(_notes_of(parsed, automaton, finder))
    notes.add(COARSE_NOTE)
    return Analysis(found, parsed.unsupported, notes.as_tuple())


def _notes_of(parsed, automaton, finder) -> tuple[str, ...]:
    """Every stage's notes, in order, each once."""
    notes = Notes(parsed.notes)
    if automaton is not None:
        notes.extend(automaton.notes)
    if finder is not None:
        notes.extend(finder.notes.as_tuple())
    return notes.as_tuple()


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
    unsupported, notes = Notes(unsupported), Notes(notes)
    unsupported.add(reason)
    notes.add(explanation)
    return Analysis(tuple(pumps), unsupported.as_tuple(), notes.as_tuple())


def _chain_text(loops: list[str]) -> str:
    r"""Where a polynomial pump bites, for a reader: "re.search retrying at
    every start position, then \s+" rather than a list of loop states."""
    text = " then ".join(loops)
    if loops[0] == SEARCH_SCAN:
        text = text.replace(f"{SEARCH_SCAN} then ", f"{SEARCH_SCAN}, then ", 1)
    return text


class Cycle(NamedTuple):
    """An EDA cycle: a position and a word that leads from it back to it in
    two different ways."""
    position: int
    letters: tuple[int, ...]   # one character set per step


class Candidate(NamedTuple):
    """A chain of loops that one word links, for the IDA search."""
    loops: list[int]                      # loop indices, in order
    holding: dict[tuple[int, int], int]   # linked pair of loops -> position to pump from
    word: tuple[int, ...]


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
        self.notes = Notes()
        # A position where the whole match may end is a dead end for backtracking,
        # except under fullmatch, which must also reach the end of the string.
        self.top_dead = set() if mode == "fullmatch" else {
            x for x, paths in automaton.final.items() if paths.free}
        # a lookbehind body has a fixed width: it cannot loop, so holds no pump
        self.views = [self._view(scope) for scope, inner in enumerate(automaton.scopes)
                      if inner.kind != LOOKBEHIND]
        self.attacks = AttackBuilder(automaton, mode, budget, self.views[TOP_SCOPE], self.notes)

    def run(self) -> None:
        scan = self.automaton.search_scan
        if not any(position.loops for x, position in enumerate(self.automaton.positions)
                   if x != scan):
            # No loop but the search scan, which needs one after it to make a
            # chain, so no pump: the pair and chain searches could only spend
            # the budget (a list of 3,000 keywords is 9,000 positions).
            self._finite_blowup()
            return
        pair_graphs = self._exponential_within_share(self.views)
        if any(p.kind == EXPONENTIAL for p in self.pumps):
            return   # nothing polynomial can be steeper than a confirmed exponential pump
        for view, pairs in zip(self.views, pair_graphs):
            self._polynomial(view, pairs)
        if not self.pumps and not self.unconfirmed:
            self._finite_blowup()
        if None in pair_graphs:
            if not self.pumps and not self.unconfirmed:
                raise BudgetExceeded("work")   # no pump, and the search was not finished
            self.notes.add("the search for exponential pumps ran out of its share of the work "
                           "limit; a steeper pump than the one reported may exist")

    def _finite_blowup(self) -> None:
        """The last check before a pattern is called safe: no pump grows with
        the input, but a fixed input may still have too many parses (see
        AttackBuilder.finite_blowup)."""
        view = self.views[TOP_SCOPE]
        found = self.attacks.finite_blowup(view)
        if found is not None:
            self._keep(view, found)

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
        self.budget.check()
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
                            if scan not in step.state
                            and self._worth_exploring(view, state, step.state)]
            for _, nxt, _ in graph[state]:
                if nxt not in seen:
                    seen.add(nxt)
                    queue.append(nxt)
        complete = not queue
        if not complete:
            graph = {state: [step for step in steps if step.state in graph]
                     for state, steps in graph.items()}
        cycles = self._without_dead_ends(view, graph)
        for members in components(cycles, lambda s: [step.state for step in cycles[s]], self.budget):
            if len(self.pumps) >= MAX_PUMPS:
                break
            self.budget.check()
            self._confirm_a_cycle(view, cycles, set(members))
        return graph, complete

    def _confirm_a_cycle(self, view: View, graph: dict, members: set) -> None:
        """Keep the first of the component's cycles that survives the checks.
        One component can hold several: through a position no string reaches
        ((b{0,2}|(?<=a).)* through the dot), or one whose word the assertions
        block, next to one that hangs; trying only the first missed those."""
        tried = 0
        for cycle in self._eda_cycles(graph, members):
            # a cycle inside a lookahead body is reported by that body's own view
            if cycle.position not in view.own:
                continue
            if tried == MAX_CYCLES_TRIED:
                return
            tried += 1
            found = self.attacks.confirm(view, EXPONENTIAL, None, cycle.position, cycle.letters,
                                         self._loop_text(view, cycle.position))
            if found is not None:
                self._keep(view, found)
                return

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
        return {state: [step for step in steps if live(step.state)]
                for state, steps in graph.items() if live(state)}

    def _eda_cycles(self, graph: dict, members: set):
        """Positions with a word that leads from each back to it along two
        different paths: through an edge with two parses, or apart and back
        together. Generated lazily, since each costs two path searches."""
        diagonal = sorted(s for s in members if s[0] == s[1])
        apart = sorted(s for s in members if s[0] != s[1])

        def inside(state):
            return ((step.mask, step.state) for step in graph[state] if step.state in members)

        def path(source, goal):
            return shortest_path(source, goal, inside, len(members) + 1, self.budget)

        for state in diagonal:
            for step in graph[state]:
                if step.twin and step.state in members:
                    yield Cycle(state[0], (step.mask,) + path(step.state, state))
        for state in diagonal:
            for other in apart[:CYCLE_DETOURS]:
                yield Cycle(state[0], path(state, other) + path(other, state))

    # IDA

    def _polynomial(self, view: View, pairs: dict) -> None:
        """Rank chains of loops linked by one pump word, longest first, and
        report the first that survives the growth check with its degree (the
        number of loops in it). Trying further chains matters: the longest
        one on paper can be blocked by an assertion while a shorter one is not."""
        loops = self._loops(view)
        links, spanning = self._links(view, loops, pairs)
        if not links:
            return
        words = list(dict.fromkeys(links.values()))
        if len(words) > 1:
            words.append(tuple(mask for word in words for mask in word))
        words += [word for word in spanning if word not in words]
        candidates = []
        for word in words[:MAX_CHAIN_WORDS]:
            found = self._chain(view, loops, links, word, pairs)
            if found:
                candidates.append(Candidate(*found, word))
        candidates.sort(key=lambda candidate: (-len(candidate.loops), len(candidate.word)))
        confirmed: list[Confirmed] = []
        chain_parts: dict[int, list[frozenset]] = {}   # id of a confirmed chain -> its loops
        for chain, holding, word in candidates:
            if sum(found.fails for found in confirmed) >= MAX_CONFIRMED_CHAINS:
                break
            idle = self.attacks.idle_scan_spellings(loops[chain[0]], word)
            if idle and self.attacks.is_every_spelling(idle, word):
                chain, idle = chain[1:], frozenset()
            # a loop no string can reach (a* behind a \b that a word character
            # before it never passes) cannot start the chain; the rest still can
            while len(chain) >= 2 and not self.attacks.reachable(view.scope,
                                                                 holding[chain[0], chain[1]]):
                chain, idle = chain[1:], frozenset()
            found = None
            # A chain the scan leads can be dropped where the chain after it
            # holds: in \b(?:\s|#)*\s(?!\b)\s*\Z only the start after a word
            # character passes \b, so re.search adds nothing, but at that one
            # start the two loops still split the run
            while found is None and len(chain) >= 2:
                start = holding[chain[0], chain[1]]
                where = _chain_text([self._innermost_loop(min(loops[i])) for i in chain])
                found = self.attacks.confirm(view, POLYNOMIAL, len(chain), start, word,
                                             self._scoped(view, where), idle)
                if found is None:
                    if self.automaton.search_scan not in loops[chain[0]] or len(chain) < 3:
                        break
                    chain, idle = chain[1:], frozenset()
            if found is not None:
                confirmed.append(found)
                chain_parts[id(found)] = [loops[i] for i in chain]
        if confirmed:
            # an attack that makes the match fail beats a steeper one that may not
            best = max(confirmed, key=lambda found: (
                found.fails, found.pump.degree,
                round(self.attacks.committed_growth(view, found.position, found.pump)),
                -len(found.pump.pump)))
            self._keep(view, best, chain_parts[id(best)])

    def _keep(self, view: View, found: Confirmed, parts: list[frozenset] | None = None) -> None:
        """Pumps whose attack makes the match fail are confirmed; the others
        are kept (never called safe) but ranked after them, with the ending
        most likely to keep the matcher busy."""
        positions = frozenset().union(*parts) if parts else frozenset({found.position})
        pump = found.pump if found.fails else self.attacks.slow_attack(view, found.position,
                                                                       found.pump)
        why = explain(self.automaton, pump.kind, pump.degree, found.position, parts, pump.pump)
        pump = self._with_bound(positions, pump)
        if why is not None and pump.bound is not None:
            # ^(a?){25}a{25}$: the run is shared out, but the loops stop at their counts
            why = replace(why, text=f"{why.text}, but the loops repeat at most "
                                    f"{pump.bound:,} times, so the work is fixed by the pattern")
        pump = replace(pump, why=why)
        (self.pumps if found.fails else self.unconfirmed).append(pump)

    def _with_bound(self, positions: frozenset, pump: Pump) -> Pump:
        """The pump with the repeat count after which it stops growing, when
        every loop around its positions (a chain's: every position of its
        loops) is a counted repeat built as a loop: (?:a|b|...|ab|cd|ef){1,16}x
        is too large to unroll 16 times, so its pump looks exponential, but 16
        repeats is all it can ever take. The search scan does not count: it
        repeats bounded work at every start, which (?:a|b){1000}c shows is
        linear (about 0.4 s of CPU at 100,000 characters, doubling with n)."""
        loops = {loop for x in positions for loop in self.automaton.positions[x].loops
                 if loop != SEARCH_SCAN}
        bounds = self.automaton.loop_bounds
        if not loops or any(loop not in bounds for loop in loops):
            return pump
        return replace(pump, bound=math.prod(bounds[loop] for loop in loops))

    def found(self) -> tuple[Pump, ...]:
        """Steepest first: every exponential pump before any polynomial one,
        and within a kind and degree, confirmed pumps (whose attack makes the
        match fail) before unconfirmed ones."""
        confirmed = {id(pump) for pump in self.pumps}
        ordered = sorted(self.pumps + self.unconfirmed, key=lambda p: (
            p.kind != EXPONENTIAL, -(p.degree or 0), id(p) not in confirmed,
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

    def _links(self, view: View, loops: list,
               pairs: dict) -> tuple[dict[tuple[int, int], tuple], list[tuple]]:
        """(i, j) -> letters of a word that loops in loops[i], leads into
        loops[j] and loops there, found in the triple product; and the
        spanning words found beside one-letter links (see _spanning_word)."""
        links, spanning = {}, []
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
                    spanning += self._spanning_words(view, p, r, word)
                    break
        return links, [word for word in dict.fromkeys(spanning) if word]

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

    def _spanning_words(self, view: View, p: int, r: int,
                        word: tuple[int, ...]) -> list[tuple[int, ...]]:
        r"""Beside a one-letter link, a longer one that also reads a character
        the letter does not allow, or two characters it allows that the
        assertions tell apart, when assertions could block the short one.

        In \b(\w+\s+)*\w+\. the letter \w links the search scan to \w+, but
        "a" * n passes \b at one start only, so that pump grows linearly. The
        quadratic one runs across words, "a " * n: re.search retries at every
        word start, where \b passes. In (?<!^\s)^\s*\#.*$ under MULTILINE the
        letter \s alone is blocked too: "\n" * n fails the lookbehind at every
        start and " " * n passes ^ at one; " \n" * n passes both at every line
        (2.55 s at 40,000 characters). Only the short words
        of _quick_link_word are tried, and the first MAX_SPANNING_WORDS that
        link are kept: in (?<!\b).*\b.*! the first, "!_", spells the pattern's
        own "!", which lets the match succeed, while " a" * n hangs."""
        if len(word) != 1 or not self.automaton.assertions:
            return []
        found: list[tuple[int, ...]] = []
        outside = [ch for ch in self.attacks.killers if not self.automaton.bit(ch) & word[0]]
        candidates = ["".join(letters) for length in range(2, QUICK_WORD_LENGTH + 1)
                      for letters in itertools.product(self.attacks.killers, repeat=length)]
        candidates = [spelled for spelled in candidates
                      if any(ch in outside for ch in spelled) or len(set(spelled)) > 1]
        # words that mix what assertions look at (a newline and another
        # character, a word character and another) first: they are the ones
        # an anchor or a boundary lets through at every start
        candidates.sort(key=lambda spelled: -self._assertion_mix(spelled))
        for spelled in candidates:
            if len(found) == MAX_SPANNING_WORDS:
                break
            crosses = any(ch in outside for ch in spelled)
            exact = tuple(self.automaton.bit(ch) for ch in spelled)
            if not view.independent:   # atomic groups: the runs must move together
                if self._links_in_product(view, p, r, spelled):
                    found.append(exact)
            elif self._links_run_by_run(view, p, r, spelled):
                # widening would let both letters be spelled alike again
                found.append(self._widened(view, p, r, spelled) if crosses else exact)
        return list(dict.fromkeys(found))

    def _assertion_mix(self, spelled: str) -> int:
        r"""How many of the things assertions look at differ inside spelled:
        being a newline (^ and $ under MULTILINE), being a word character
        (\b and \B)."""
        newline = len({ch == "\n" for ch in spelled}) > 1
        word = len({syntax.is_word_char(ch, self.automaton.ascii_only) for ch in spelled}) > 1
        return newline + word

    def _links_in_product(self, view: View, p: int, r: int, word: str) -> bool:
        """Does word link p to r with the runs read together (see _links)?"""
        scan = p == self.automaton.search_scan
        states = {(p, r)} if scan else {(p, p, r)}
        for ch in word:
            bit = self.automaton.bit(ch)
            states = {nxt for s in states for _, nxt, _ in view.successors(s, bit)}
        return ((r, r) if scan else (p, r, r)) in states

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
        while holding:
            chain = self._longest_chain(len(loops), holding)
            # A chain must start where some string reaches; one that cannot
            # would hide a shorter one that can (fuzz case 1114). Checked on
            # the chain found only: a prefix search per link costs too much
            # (a*a*...a* x 300).
            if len(chain) < 2 or self.attacks.reachable(view.scope, holding[chain[0], chain[1]]):
                return chain, holding
            del holding[chain[0], chain[1]]
        return None

    @staticmethod
    def _longest_chain(count: int, holding: dict) -> list[int]:
        longest = {}
        for i in reversed(range(count)):    # loops are sources first
            nexts = [longest[j] for (a, j) in holding if a == i and j in longest]
            longest[i] = [i] + max(nexts, key=len, default=[])
        return max(longest.values(), key=len)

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
