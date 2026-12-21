r"""Turn a pump found in the products into an attack, and check that it grows.
See docs/DESIGN.md, "attacks.py: spelling and checking a pump".

The products of views.py assume every assertion passes and spell nothing.
This module makes the claim concrete and checks it on strings:

* spell the pump so the assertions let it through (a newline before a
  multiline ^, a non-word character before \b), trying a few spellings;
* find a prefix and a suffix that make the whole match fail, so that the
  matcher must backtrack through every parse. Under re.search the text
  before the pumps matters too (in ^\s+|\s+$, "   x" matches at once but
  "x   x" does not), and endings can need two characters (after .*$ a lone
  newline lets $ match);
* count the automaton's runs on prefix + pump * n, with every assertion and
  lookaround evaluated exactly, at two values of n. Runs include every path
  the matcher can take, so a pump whose count grows only linearly cannot
  hang it and is dropped: that is what keeps assertions from causing false
  alarms without ever hiding a real hang.

Algorithm, in plain words: prefixes are a breadth-first search over (position,
last characters read) from the start; the leads in front of a pump and the
endings after it are breadth-first searches that keep one string per state
the matcher can be left in; a match is simulated as a set of positions read
character by character; runs are counted by dynamic programming over the
automaton (the number of paths ending at each position after each
character). Growth is the log2 of the run count's ratio when the pumps
double (32 to 64), looked at again at 128 pumps before a pump is dropped, so
that a large fixed cost at one start cannot hide a quadratic. With no pump,
the same counting finds a fixed input with over FINITE_RUNS runs (Russ Cox's
a?^n a^n), or a fixed number of runs repeated at every character under
re.search (nested bounded repeats).

The attack shape prefix + pump * n + suffix is the one of Weideman et al.
(CIAA 2016, see ambiguity.py); the run counting and the growth check are this
project's. The key decision is that dropping is decided only by that
over-counting check; everything that is not an upper bound (choosing a
spelling, an ending or the stronger of two chains) only ranks pumps that
have already passed it.
"""
from __future__ import annotations

import math
from collections import deque
from functools import reduce
from typing import NamedTuple

from . import syntax
from .budget import Budget
from .model import FINITE, POLYNOMIAL, Pump
from .nfa import ATOMIC, LOOKAHEAD, NFA, START, TOP_SCOPE
from .notes import Notes
from .paths import Paths
from .views import View

MAX_LEADS = 48             # distinct search states tried in front of a pump
MAX_ENDINGS = 48           # distinct states tried after the pumps
MAX_SPELLINGS = 8          # spellings of one pump word tried against the assertions
MAX_PREFIX_STATES = 20_000 # (position, last characters) pairs a prefix search may visit
# Pumps an attack is checked with. More than any bounded repeat is unrolled
# (16 copies), so that a counting pattern like (.*a){6} cannot be satisfied
# by the pumps themselves at the count checked but not at the count used.
FAILURE_CHECK_PUMPS = 40
# A pattern with no pump can still have very many parses for one input whose
# length its own size sets (a?a?...a?aa...a): this many runs of the automaton
# on an input of at most MAX_FINITE_LENGTH characters make it a finding.
FINITE_RUNS = 2 ** 22
MAX_FINITE_LENGTH = 200
# Under re.search the same parses come back at every start (see
# _per_character_blowup): from this many runs per start, an input of a fixed
# length passes SCAN_ATTACK_RUNS runs, about a second of CPython's matcher
# (18 ns a run, measured on (a{1,5}){1,5}b), within MAX_SCAN_ATTACK_LENGTH.
MIN_RUNS_PER_START = 2 ** 10
SCAN_ATTACK_RUNS = 2 ** 26
MAX_SCAN_ATTACK_LENGTH = 100_000
MAX_PAIR_UNITS = 16        # two-character units tried for a per-character blow-up
# How the note on a pump with no failing ending begins (api.py drops it from a proven hang).
NO_FAILING_ENDING_NOTE = "no prefix and suffix make the match fail around"
# Failing attacks compared by their run count before one is kept (see _failing_attack).
MAX_FAILING_ATTACKS = 6
GROWTH_PUMPS = 32          # run counts are compared at n = 32 and n = 64 pumps
# Pumps re.search may start inside and still count as idle (see idle_scan_spellings):
# a fixed number of starts costs a fixed factor, not one that grows with n.
IDLE_SCAN_PUMPS = 1
SUPERLINEAR = 1.5          # log2 of the growth when n doubles: 1 is linear, 2 quadratic


class Confirmed(NamedTuple):
    """A pump that survived the checks, and whether its attack makes the match fail."""
    pump: Pump
    fails: bool
    position: int   # where the pump starts in the automaton


class Attack(NamedTuple):
    prefix: str
    suffix: str


class Explored(NamedTuple):
    """Strings found by a breadth-first search, one per distinct state."""
    strings: list[str]
    complete: bool   # every distinct state was found within the limit


class Work(NamedTuple):
    """The automaton's runs on one subject, summed over every index."""
    total: int
    succeeded: int
    reached: bool    # some run stood on the pump's position after the prefix
    read: int        # characters of the subject counted (fewer when stopped early)


class Growth(NamedTuple):
    log2_ratio: float   # how much the run count grows when the pumps double
    reached: bool


class AttackBuilder:
    """Confirms and spells pumps for one analysis; caches the leads and the
    endings it explores, which depend only on the automaton."""

    def __init__(self, automaton: NFA, mode: str, budget: Budget, top_view: View,
                 notes: Notes) -> None:
        self.automaton = automaton
        self.mode = mode
        self.budget = budget
        self.top_view = top_view
        self.notes = notes
        self._lead_cache: Explored | None = None
        self._ending_cache: dict[tuple, Explored] = {}
        self._prefix_cache: dict[tuple[int, int], str | None] = {}
        self.killers = self._distinct_characters()
        self._lookahead = any(scope.kind == LOOKAHEAD for scope in automaton.scopes)
        self.readable = sorted(self.killers, key=automaton.alphabet.index)
        self.preferred = list(dict.fromkeys(["\n", " "] + self.killers))
        # characters before an index that assertions there can look at
        self.context_chars = max(1, automaton.history)

    def _distinct_characters(self) -> list[str]:
        r"""One character per class the automaton cannot tell apart (same
        positions accept it, same answer for \b and a multiline ^ or $),
        most foreign first: punctuation, then spaces, then letters. Trying
        one per class keeps the searches below small and loses nothing."""
        masks = {pos.mask for pos in self.automaton.positions}
        ordered = sorted(self.automaton.alphabet,
                         key=lambda c: (c.isalnum(), c.isspace(), c == "\n"))
        chosen = {}
        for ch in ordered:
            bit = self.automaton.bit(ch)
            signature = (tuple(bool(mask & bit) for mask in masks), ch == "\n",
                         syntax.is_word_char(ch, self.automaton.ascii_only))
            chosen.setdefault(signature, ch)
        return list(chosen.values())

    def confirm(self, view: View, kind: str, degree: int | None, position: int,
                 word: tuple[int, ...], where: str,
                 idle_scan: frozenset = frozenset()) -> Confirmed | None:
        """The candidate as a Pump, and whether its attack makes the match
        fail; None if it is dropped.

        It is dropped only when the growth check reached the pump and saw the
        work grow linearly under every spelling: a pump no attack string
        reached could not be measured, so it is kept. A spelling with a
        prefix and suffix that make the match fail is preferred; the degree
        claimed is the smaller of the chain length and the measured growth.
        Without any assertion in the pattern counting runs would only repeat
        the product search, so the growth check is skipped. Under the
        spellings in idle_scan the chain's first loop, the search scan, adds
        nothing (see idle_scan_spellings), so they claim one degree less."""
        prefix = self._prefix(view.scope, position)
        if prefix is None:
            return None
        unconfirmed, reached = None, False
        for spelling in self._spellings(word):
            claimed = degree - 1 if spelling in idle_scan else degree
            if kind == POLYNOMIAL and claimed < 2:
                reached = True   # analysed, and the scan stops before the pumps matter
                continue
            attack = self._failing_attack(view, position, prefix, spelling)
            if self.automaton.assertions:
                growth = self._growth(view, position, attack.prefix if attack else prefix,
                                      spelling)
                reached = reached or growth.reached
                if kind == POLYNOMIAL:
                    claimed = min(claimed, round(growth.log2_ratio))
                if growth.log2_ratio < SUPERLINEAR or (kind == POLYNOMIAL and claimed < 2):
                    continue
            if attack is not None:
                pump = Pump(kind, claimed, attack.prefix, spelling, attack.suffix, where)
                return Confirmed(pump, True, position)
            if unconfirmed is None:
                unconfirmed = Pump(kind, claimed, prefix, spelling, self._plain_ending(), where)
        if unconfirmed is not None:
            return Confirmed(unconfirmed, False, position)
        if not reached:
            self.notes.add(f"kept the pump {self.spell(word)!r} at {where} as a static finding: "
                           f"no attack string reached it, so its growth could not be measured")
            pump = Pump(kind, degree, prefix, self.spell(word), self._plain_ending(), where)
            return Confirmed(pump, False, position)
        tried = len(self._spellings(word))
        self.notes.add(f"dropped the pump {self.spell(word)!r} at {where}: with assertions "
                       f"evaluated, the work grew only linearly in the {tried} spelling(s) tried")
        return None

    def committed_growth(self, view: View, position: int, pump: Pump) -> float:
        """Growth with atomic groups leaving only when they cannot go on (what
        a possessive repeat does). Not an upper bound, so it never drops a
        pump; it only ranks confirmed ones: a pump that grows only because the
        count lets an atomic group exit everywhere is a weak attack."""
        if not any(scope.kind == ATOMIC for scope in self.automaton.scopes):
            return 0.0   # only atomic groups make the two counts differ
        return self._growth(view, position, pump.prefix, pump.pump, commit=True).log2_ratio

    def idle_scan_spellings(self, component: frozenset, word: tuple[int, ...]) -> frozenset:
        r"""The spellings of word under which the search scan adds no degree
        to this chain.

        re.search moves to the next start only when the current one fails, so
        the scan costs a factor n only if the starts inside the pumps are
        reached. They are not if, whatever comes before the pumps (every lead,
        see _leads) and whatever follows them (every ending, see _endings),
        the match succeeds at a start before the pumps or inside the first
        IDLE_SCAN_PUMPS of them: in (?m)^\s*$ spelled with newlines, after a
        lead "!" the start after the first newline succeeds. Decided only
        when leads and endings are complete and simulation is exact, since a
        simulated match must then be a real one. Spellings are told apart
        because assertions are: spelled with spaces, the same pump never
        gets past ^ at a later start, which the growth check sees by itself.
        """
        if self.automaton.search_scan not in component or not self.automaton.exact:
            return frozenset()
        idle = set()
        for spelling in self._spellings(word):
            # no lead first: it usually settles the question without the full list
            if not self._first_start_wins(spelling, ""):
                continue
            leads, complete = self._leads()
            if complete and all(self._first_start_wins(spelling, lead) for lead in leads[1:]):
                idle.add(spelling)
        return frozenset(idle)

    def is_every_spelling(self, spellings: frozenset, word: tuple[int, ...]) -> bool:
        """Are these all the spellings of word that are tried?"""
        return spellings.issuperset(self._spellings(word))

    def _first_start_wins(self, spelling: str, lead: str) -> bool:
        """Does every ending let the match succeed at a start inside lead or
        the first pumps, so that re.search never retries further in?"""
        body = lead + spelling * FAILURE_CHECK_PUMPS
        alive = self._run(self.top_view, {START}, body + "\x00", 0, len(body), True,
                          last_start=len(lead) + len(spelling) * IDLE_SCAN_PUMPS)
        if alive is None:
            return True   # it succeeded within the pumps already
        if not all(self._succeeds_from(self.top_view, alive, body, ending)
                   for ending in self.killers):
            return False   # cheap: one ending that fails settles it
        endings, complete = self._endings(self.top_view, alive, body)
        return complete and all(self._succeeds_from(self.top_view, alive, body, ending)
                                for ending in endings)

    def spell(self, word: tuple[int, ...], prefer: str | None = None) -> str:
        """One character per letter: prefer where the letter allows it, else
        the most readable one."""
        bit = self.automaton.bit(prefer) if prefer else 0
        return "".join(prefer if mask & bit else self.automaton.char(mask) for mask in word)

    def _spellings(self, word: tuple[int, ...]) -> list[str]:
        """The readable spelling, then spellings that favour a newline, a space
        and the other non-word characters: what assertions look at."""
        spellings = [self.spell(word)]
        for prefer in self.preferred:
            if len(spellings) >= MAX_SPELLINGS:
                break
            spelling = self.spell(word, prefer)
            if spelling not in spellings:
                spellings.append(spelling)
        return spellings

    def reachable(self, scope: int, target: int) -> bool:
        """Does some string bring a run to target (see _prefix)?"""
        return self._prefix(scope, target) is not None

    def _prefix(self, scope: int, target: int) -> str | None:
        r"""Shortest string that brings a run from the start to target,
        preferably without passing a position where the match could already
        succeed, and that gets past every assertion on the way: (?<=x)(a+)+$ is reached only
        through an x. The search keeps the last characters read, as many as
        the widest lookbehind reads; lookaheads are assumed to pass, since
        what follows is not chosen yet."""
        if (scope, target) not in self._prefix_cache:
            self._prefix_cache[scope, target] = self._shortest_prefix(scope, target)
        return self._prefix_cache[scope, target]

    def _shortest_prefix(self, scope: int, target: int) -> str | None:
        if target == self.automaton.search_scan:
            return ""   # the scan stands for "any number of characters before the start"
        # Avoid positions where the match may already end when possible. When
        # not, pass through them: the matcher tries its other options there
        # before ending (a(?:a+a+b|) ends only after a+a+b has backtracked).
        return (self._prefix_search(scope, target, self.top_view.dead)
                or self._prefix_search(scope, target, frozenset()))

    def _prefix_search(self, scope: int, target: int, avoid) -> str | None:
        allowed = self.automaton.allows_prefix(scope) - (avoid - {target})
        parents = {(START, ""): None}
        queue = deque(parents)
        while queue:
            self.budget.check()
            node = queue.popleft()
            if node[0] == target:
                return self._spell_back(parents, node)
            for step in self._prefix_steps(node, allowed, target):
                if step not in parents:
                    if len(parents) >= MAX_PREFIX_STATES:
                        return None
                    parents[step] = node
                    queue.append(step)
        return None

    def _prefix_steps(self, node: tuple[int, str], allowed: frozenset, target: int):
        """(position, last characters) after one more character from node,
        keeping only steps whose assertions pass."""
        x, context = node
        positions = self.automaton.positions
        for y, by_scope in self.automaton.edges[x].items():
            if y not in allowed:
                continue
            paths = reduce(Paths.plus, by_scope.values())
            candidates = [ch for ch in self.readable if positions[y].mask & self.automaton.bit(ch)]
            if not self.automaton.assertions:
                candidates = candidates[:1]   # nothing looks at which one it is
            self.budget.spend(1 + len(candidates))
            for ch in candidates:
                text = context + ch
                # what follows is not chosen yet: a lookahead that needs it may pass
                if self.automaton.parses(paths, text, len(context), known=len(text),
                                         undecided=True):
                    yield y, text[-self.context_chars:]

    @staticmethod
    def _spell_back(parents: dict, node: tuple[int, str]) -> str:
        letters = []
        while parents[node] is not None:
            letters.append(node[1][-1])
            node = parents[node]
        return "".join(reversed(letters))

    def _failing_attack(self, view: View, position: int, prefix: str,
                        word: str) -> Attack | None:
        r"""(prefix, suffix) such that no run succeeds on prefix + word * n + suffix,
        so the matcher has to backtrack through every parse before giving up.

        Under re.search what stands before the pumps matters as much as what
        follows them: in ^\s+|\s+$ the first alternative succeeds at once on
        "   x" but fails on "x   x". So every lead (see _leads) is tried in
        front of the prefix; the search scan lets a run reach the pump after
        any lead. Endings may need more than one character: after .*$ a
        lone newline lets $ match, a newline and one more character does not.

        Of the first MAX_FAILING_ATTACKS that fail, the one that leaves the
        matcher the most runs to try is kept: in (?=.*b)(a+)+$ the ending "!"
        fails at once, since the lookahead finds no b, while "b" satisfies the
        lookahead and then fails $, after 2^n tries ('a' * 57,110 + '!'
        was once reported against a 31-character hang)."""
        found: list[Attack] = []
        for lead in self._leads_cheapest_first(view):
            body = lead + prefix + word * FAILURE_CHECK_PUMPS
            alive = self._alive_after(view, position, lead + prefix, body)
            if alive is None:
                continue
            for ending in self._endings_cheapest_first(view, alive, body):
                if (not self._succeeds_from(view, alive, body, ending)
                        and not self._succeeds_anywhere(view, position, lead + prefix,
                                                        body + ending)):
                    found.append(Attack(lead + prefix, ending))
                    # only a lookahead can make one failing ending fail
                    # before the pump: without one, the first is as good
                    if len(found) == (MAX_FAILING_ATTACKS if self._lookahead else 1):
                        return self._busiest(view, position, word, found)
        return self._busiest(view, position, word, found) if found else None

    def _busiest(self, view: View, position: int, word: str, attacks: list[Attack]) -> Attack:
        """The attack whose runs, counted with every assertion and lookaround
        evaluated on the whole text, are the most: the first on a tie."""
        if len(attacks) == 1:
            return attacks[0]

        def runs(attack: Attack) -> int:
            text = attack.prefix + word * GROWTH_PUMPS + attack.suffix
            return self._work(view, position, attack.prefix, text).total

        counts = [runs(attack) for attack in attacks]
        return attacks[counts.index(max(counts))]

    def _succeeds_anywhere(self, view: View, position: int, prefix: str, subject: str) -> bool:
        r"""Does a run succeed somewhere on the whole subject? The check from the
        positions alive after the pumps cannot see a success at an earlier
        start that a lookahead decides only by reading the ending: (?=b+\W)
        matches at the first start once the ending is "!"."""
        runs, start = self._runs_from(view, position, prefix)
        alive = self._run(view, set(runs), subject, start, len(subject), self._anywhere(view))
        return alive is None or view.accepts(alive, subject, len(subject))

    def _leads_cheapest_first(self, view: View):
        """No lead first: it is almost always enough, and the full list of
        leads costs a search of its own."""
        yield ""
        if view.scope == TOP_SCOPE:
            yield from self._leads().strings[1:]

    def _endings_cheapest_first(self, view: View, alive: set[int], body: str):
        """Single characters and the end of the text first, then the longer
        endings of _endings, which cost a search of their own."""
        yield from self.killers
        yield ""
        yield from (ending for ending in self._endings(view, alive, body).strings
                    if len(ending) > 1)

    def _plain_ending(self) -> str:
        """The ending used when none was found that makes the match fail: the
        most foreign character the automaton tells apart (punctuation first)."""
        return self.killers[0]

    def finite_blowup(self, view: View) -> Confirmed | None:
        r"""An input of fixed length on which the matcher has very many parses
        to try, for a pattern with no pump. In a?a?...a?aa...a (n of each,
        Russ Cox's example) the a's split between the optional and the
        required ones in ~2^n ways, and a failing match tries them all. The
        input grows with the pattern, not with the attacker, so the finding
        is its own kind, FINITE, with a fixed attack: prefix + suffix and an
        empty pump. Uniform strings are tried, one per class of characters
        the automaton tells apart; the shortest that passes FINITE_RUNS runs
        is kept, but never shorter than the pattern's minimum width: sre
        refuses a shorter input before trying anything ('a'*9 against
        a?^25 a^25 takes microseconds, 'a'*25 over a second).

        Unlike a pump's, this attack need not make the match fail: the slow
        input may well match in the end, after trying almost every parse
        first (a?^25 a^25 matches 'a'*25 only once all 25 a? have given back
        their a). A suffix that makes it fail is added when one exists."""
        shortest = self.automaton.min_width
        length = min(MAX_FINITE_LENGTH, max(len(self.automaton.positions) + 1, shortest))
        best = None
        for ch in self.readable:
            # runs that reach a position where the match may end stop there:
            # ((?:a|b)* x 40 matches at once, however many parses it has)
            work = self._work(view, START, "", ch * length, stop_at=FINITE_RUNS, live_only=True)
            needed = max(work.read, shortest)
            if work.total >= FINITE_RUNS and (best is None or needed < len(best)):
                best = ch * needed
        if best is None:
            return self._per_character_blowup(view, length)
        if self.automaton.search_scan is not None:
            # Under re.search the starts multiply the fixed input's parses: a
            # longer attack that still fails is the stronger one. On its 24
            # fixed characters ([a-z]{1,10}){1,10}! took 0.93 s, under the
            # budget, while "a" * 100 ran past 60 s of CPU.
            repeated = self._per_character_blowup(view, length, must_fail=True)
            if repeated is not None:
                return repeated
        where = "the pattern itself: no loop, but its parses multiply with its size"
        self.notes.add(f"{len(best)} characters already give the matcher over {FINITE_RUNS:,} "
                       f"ways to try: the work grows with the pattern, not with the input")
        attack = self._failing_attack(view, START, best, "") or Attack(best, "")
        # confirmed by the run count itself, whether or not the attack fails
        return Confirmed(Pump(FINITE, None, attack.prefix, "", attack.suffix, where), True, START)

    def _per_character_blowup(self, view: View, window: int,
                              must_fail: bool = False) -> Confirmed | None:
        r"""A fixed number of parses retried at every character of the input.

        (a{1,5}){1,5}b has no loop, but on "a" * n each start splits the next
        25 a's in 3,905 ways before failing, and re.search tries all n
        starts. The time grows linearly with n, but thousands of times over:
        100,000 a's take 7 s in CPython (doubling n doubles it, measured), so
        no degree is claimed: it is a FINITE finding whose attack is sized
        to SCAN_ATTACK_RUNS runs. A loop in front does what the search scan
        does: under fullmatch, .{2,}(?:a{1,6}){2,5}! gives back one character
        at a time and retries the bounded repeats after each.

        The runs per character are measured as the runs a second window of
        the same unit adds, per character, with every assertion evaluated:
        behind \b only the first start works, so \b(a{1,5}){1,5}\b on
        "a" * n stays cheap and is not flagged. Units are single characters
        and the pairs of characters the automaton reads in a row, since
        ((?:ab){0,5}){2,6} only blows up on "ab" * n. With must_fail, only an
        attack with an ending that makes the match fail is returned (where a
        short fixed attack exists, a long one that matches is no better)."""
        if view.scope != TOP_SCOPE:
            return None
        best = None
        for unit in self._units():
            repeats = -(-window // len(unit))
            first = self._work(view, START, "", unit * repeats, live_only=True).total
            if first < MIN_RUNS_PER_START:
                continue
            both = self._work(view, START, "", unit * (2 * repeats), live_only=True).total
            per_char = (both - first) // (repeats * len(unit))
            if per_char >= MIN_RUNS_PER_START and (best is None or per_char > best[1]):
                best = (unit, per_char)
        if best is None:
            return None
        unit, per_char = best
        # the ending is chosen on a short stand-in: simulating the whole attack costs as much
        sample = unit * (2 * -(-window // len(unit)))
        attack = self._failing_attack(view, START, sample, "")
        fails = attack is not None and attack.prefix == sample
        if must_fail and not fails:
            return None
        ending = attack.suffix if fails else self._plain_ending()
        # never shorter than the two windows measured: a start needs that many
        # characters ahead of it to meet all its parses
        length = min(MAX_SCAN_ATTACK_LENGTH,
                     max(len(sample), -(-SCAN_ATTACK_RUNS // per_char)))
        self.notes.add(f"every character of {unit!r} * n makes the matcher retry about "
                       f"{per_char:,} ways: the work grows linearly with the input, but "
                       f"{per_char:,} times over ({length:,} characters give about "
                       f"{length * per_char:,} runs)")
        where = "every character of the input: no pump, but each retry has many parses"
        prefix = unit * -(-length // len(unit))
        return Confirmed(Pump(FINITE, None, prefix, "", ending, where), True, START)

    def _units(self) -> list[str]:
        """Single characters, then pairs the automaton reads one after the
        other (one per pair of position classes, at most MAX_PAIR_UNITS)."""
        units = list(self.readable)
        positions = self.automaton.positions
        skip = {START, self.automaton.search_scan}
        for x, targets in enumerate(self.automaton.edges):
            if x in skip:
                continue
            for y in targets:
                if y in skip or len(units) >= len(self.readable) + MAX_PAIR_UNITS:
                    continue
                pair = self.automaton.char(positions[x].mask) + self.automaton.char(positions[y].mask)
                if pair[0] != pair[1] and pair not in units:
                    units.append(pair)
        return units

    def slow_attack(self, view: View, position: int, pump: Pump) -> Pump:
        """The unconfirmed pump with the ending most likely to keep the matcher
        busy (see _likeliest_slow_attack); worked out only for a pump that is
        reported, since it costs a run count per ending."""
        self.notes.add(f"{NO_FAILING_ENDING_NOTE} {pump.pump!r} * n in "
                       f"the model; the matcher may succeed before backtracking through "
                       f"every parse")
        attack = self._likeliest_slow_attack(view, position, pump.prefix, pump.pump)
        return Pump(pump.kind, pump.degree, attack.prefix, pump.pump, attack.suffix, pump.where)

    def _likeliest_slow_attack(self, view: View, position: int, prefix: str,
                               word: str) -> Attack:
        r"""When every ending lets the match succeed, the matcher still hangs if
        it meets the success late: choose the ending with the most runs per
        successful run (counted with assertions evaluated), so that the
        successes are a small part of what has to be tried first. For
        ^([\s\S]*?)([^/]+?|)/*$ an ending "/a" leaves almost no split that
        succeeds, where "!" lets every split succeed at once."""
        checked = prefix + word * FAILURE_CHECK_PUMPS
        alive = self._alive_after(view, position, prefix, checked)
        explored = self._endings(view, alive, checked).strings if alive is not None else []
        # one ending per state is enough to decide failure, not to rank: "a"
        # and "/a" leave the same positions alive but kill different runs
        singles = list(dict.fromkeys(self.killers + [e for e in explored if len(e) == 1]))
        endings = list(dict.fromkeys([""] + explored + singles
                                     + [a + b for a in singles for b in singles]))
        body = prefix + word * GROWTH_PUMPS
        # atomic groups hold on as long as they can: counted otherwise, (?>\s{2,})\B
        # would seem to succeed inside every run of spaces
        commit = any(scope.kind == ATOMIC for scope in self.automaton.scopes)
        def runs_per_success(ending):
            work = self._work(view, position, prefix, body + ending, commit)
            # in logarithms: counts of exponential pumps pass what a float holds
            return math.log2(1 + work.total) - math.log2(1 + work.succeeded), -len(ending)

        return Attack(prefix, max(endings, key=runs_per_success))

    def _leads(self) -> Explored:
        """Short strings that put re.search in every distinct state it can be in
        before the pumps begin, without having succeeded yet; and whether that
        list is complete. Without the scan (match, fullmatch) nothing may
        precede the pattern's own prefix, so the only lead is the empty one."""
        if self._lead_cache is None:
            if self.automaton.search_scan is None:
                self._lead_cache = Explored([""], False)
            else:
                start = frozenset({START})
                self._lead_cache = self._distinct_extensions(self.top_view, start, "", MAX_LEADS)
        return self._lead_cache

    def _endings(self, view: View, alive: set[int], before: str) -> Explored:
        """Short strings to put after before (the text so far), one per
        distinct state the matcher can be left in, and whether that list is
        complete. They depend only on the positions alive and on what
        assertions can see of before, so they are computed once per state."""
        context = before[-self.context_chars:]
        key = (view.scope, frozenset(alive), self._look_back(context))
        if key not in self._ending_cache:
            self._ending_cache[key] = self._distinct_extensions(view, frozenset(alive), context,
                                                                MAX_ENDINGS)
        return self._ending_cache[key]

    def _distinct_extensions(self, view: View, alive: frozenset, context: str,
                             limit: int) -> Explored:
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
        return Explored(found, not frontier)

    def _look_back(self, text: str) -> tuple | str | None:
        r"""What assertions at the end of text can see of it: for \b, \B and a
        multiline ^, whether the last character is a word character or a
        newline; with lookbehinds, the last characters they read."""
        if not text:
            return None
        if self.automaton.history:
            return text[-self.automaton.history:]
        return syntax.is_word_char(text[-1], self.automaton.ascii_only), text[-1] == "\n"

    def _anywhere(self, view: View) -> bool:
        """Can a run succeed before the end of the subject? Not for the whole
        pattern under fullmatch."""
        return view.scope != TOP_SCOPE or self.mode != "fullmatch"

    def _alive_after(self, view: View, position: int, prefix: str,
                     body: str) -> set[int] | None:
        """Positions alive once body is read, or None if a run already succeeded."""
        runs, start = self._runs_from(view, position, prefix)
        # a sentinel after the body keeps $ and \Z from seeing an end there
        return self._run(view, set(runs), body + "\x00", start, len(body), self._anywhere(view))

    def _succeeds_from(self, view: View, alive: set[int], before: str, ending: str) -> bool:
        """Does a run alive after before succeed once ending is read?"""
        context = before[-self.context_chars:]
        text = context + ending
        states = self._run(view, set(alive), text, len(context), len(text), self._anywhere(view))
        return states is None or view.accepts(states, text, len(text))

    def _runs_from(self, view: View, position: int, prefix: str) -> tuple[dict[int, int], int]:
        """Where the matcher stands when the pump begins: the whole match starts
        at index 0; a sub-search starts at the pump's position after prefix."""
        if view.scope == TOP_SCOPE:
            return {START: 1}, 0
        return {position: 1}, len(prefix)

    def _growth(self, view: View, position: int, prefix: str, word: str,
                commit: bool = False) -> Growth:
        """How much the automaton's run count grows when the number of pumps
        doubles, and whether a run reached the pump at all. Runs of the
        automaton include every path the matcher can take, so a pump that is
        reached and whose count stays linear cannot hang it."""
        small = self._work(view, position, prefix, prefix + word * GROWTH_PUMPS, commit)
        large = self._work(view, position, prefix, prefix + word * (2 * GROWTH_PUMPS), commit)
        # log2 of each count, not of their quotient: an exponential count can
        # pass what a float holds (math.log2 takes integers of any size)
        ratio = math.log2(large.total) - math.log2(small.total) if small.total else 0.0
        if ratio < SUPERLINEAR:
            ratio = max(ratio, self._growth_past_a_constant(view, position, prefix, word,
                                                            commit, small.total, large.total))
        return Growth(ratio, large.reached)

    def _growth_past_a_constant(self, view: View, position: int, prefix: str, word: str,
                                commit: bool, small: int, large: int) -> float:
        r"""A second look before a pump is dropped as linear: the growth of what
        each doubling adds, so that a large fixed amount of work cancels out.
        In (?:c)*+\A(\w{0,6}){1,5}a the start before the c's splits them in
        thousands of ways, and at 32 and 64 pumps that one start hides the
        quadratic part (each later start reads the rest of the c's before \A
        fails), which shows once the counts at 64 and 128 are compared too."""
        larger = self._work(view, position, prefix, prefix + word * (4 * GROWTH_PUMPS),
                            commit).total
        if large <= small or larger <= large:
            return 0.0
        return math.log2(larger - large) - math.log2(large - small)

    def _work(self, view: View, position: int, prefix: str, subject: str,
              commit: bool = False, stop_at: int | None = None,
              live_only: bool = False) -> Work:
        """Runs of the automaton on subject summed over every index, how many
        of them succeed (with assertions evaluated), and whether a run stood
        on position once the prefix was read. With commit, a run inside an
        atomic group leaves it only where it cannot go on inside. With
        stop_at, counting stops once the total reaches it: Work.total is then
        the run count up to the shortest prefix of subject that reaches it.
        With live_only, a run that reaches a position where the match may end
        stops there, as the matcher does."""
        counts, start = self._runs_from(view, position, prefix)
        total = succeeded = 0
        reached = False
        anywhere = self._anywhere(view)
        for index in range(start, len(subject)):
            self.budget.spend(1 + sum(len(view.edges[x]) for x in counts))
            bit = self.automaton.bit(subject[index])
            following = {}
            for x, runs in counts.items():
                edges = view.moves.get(x, ()) if live_only else view.edges[x]
                if commit and view.group[x] is not None:
                    edges = view.committed_edges(x, subject, index)
                for edge in edges:
                    if edge.mask & bit:
                        parses = view.parses(edge, subject, index)
                        if parses:
                            following[edge.target] = following.get(edge.target, 0) + runs * parses
            counts = following
            total += sum(counts.values())
            if stop_at is not None and total >= stop_at:
                return Work(total, succeeded, reached, index + 1)
            reached = reached or (index >= len(prefix) and position in counts)
            if anywhere or index + 1 == len(subject):
                succeeded += sum(runs for x, runs in counts.items() if x in view.accepting
                                 and self.automaton.parses(view.accepting[x], subject, index + 1)
                                 and not (commit and view.holds_on(x, subject, index + 1)))
        return Work(total, succeeded, reached, len(subject))

    def _run(self, view: View, states: set[int], subject: str, start: int, stop: int,
             anywhere: bool, last_start: int | None = None) -> set[int] | None:
        r"""Simulate subject[start:stop]: the positions alive at stop, or None if a
        run surely succeeded at an index before stop (when anywhere allows that).
        Anything after stop is a sentinel for $ and \Z, not text: a lookahead
        that would need it is undecided, and what is undecided does not pass."""
        known = stop if stop < len(subject) else None
        for index in range(start, stop):
            self.budget.check()
            if anywhere and view.accepts(states, subject, index, known):
                return None
            if not states:
                return states
            states = view.step(states, subject, index, known)
            if last_start is not None and index >= last_start:
                states.discard(self.automaton.search_scan)
        return states
