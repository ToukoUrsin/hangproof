r"""Turn a pump found in the products into an attack, and check that it grows.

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

The key decision is that dropping is decided only by that over-counting
check; everything that is not an upper bound (choosing a spelling, an ending
or the stronger of two chains) only ranks pumps that have already passed it.
"""
from __future__ import annotations

import math
from collections import deque

from . import syntax
from .model import Pump
from .nfa import NFA, START, TOP_SCOPE, Budget
from .views import View, shortest_path

MAX_LEADS = 48             # distinct search states tried in front of a pump
MAX_ENDINGS = 48           # distinct states tried after the pumps
MAX_SPELLINGS = 8          # spellings of one pump word tried against the assertions
GROWTH_PUMPS = 32          # run counts are compared at n = 32 and n = 64 pumps
SUPERLINEAR = 1.5          # log2 of the growth when n doubles: 1 is linear, 2 quadratic


class AttackBuilder:
    """Confirms and spells pumps for one analysis; caches the leads and the
    endings it explores, which depend only on the automaton."""

    def __init__(self, automaton: NFA, mode: str, budget: Budget, top_view: View,
                 notes: list[str]) -> None:
        self.automaton = automaton
        self.mode = mode
        self.budget = budget
        self.top_view = top_view
        self.notes = notes
        self._lead_cache: tuple[list[str], bool] | None = None
        self._ending_cache: dict[tuple, tuple[list[str], bool]] = {}
        self.killers = self._distinct_characters()
        self.preferred = list(dict.fromkeys(["\n", " "] + self.killers))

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
        self._note(f"dropped the pump {self.spell(word)!r} at {where}: with assertions "
                   f"evaluated, the work grows only linearly however it is spelled")
        return None

    def committed_growth(self, view: View, position: int, pump: Pump) -> float:
        """Growth with atomic groups leaving only when they cannot go on (what
        a possessive repeat does). Not an upper bound, so it never drops a
        pump; it only ranks confirmed ones: a pump that grows only because the
        count lets an atomic group exit everywhere is a weak attack."""
        return self._growth(view, position, pump.prefix, pump.pump, commit=True)

    def scan_is_idle(self, component: frozenset, word: tuple[int, ...]) -> bool:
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
        self._note(f"re.search succeeds before reaching {self.spell(word)!r} * n whatever "
                   f"surrounds it, so trying later starts adds nothing")
        return True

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

    def _prefix(self, scope: int, target: int) -> str | None:
        """Shortest string that brings a run from the start to target without
        passing a position where the match could already succeed."""
        if target == self.automaton.search_scan:
            return ""   # the scan stands for "any number of characters before the start"
        allowed = self.automaton.allows_prefix(scope)
        positions = self.automaton.positions

        def neighbours(x):
            for y in self.automaton.edges[x]:
                if y in allowed and positions[y].mask and (y == target or y not in self.top_view.dead):
                    yield positions[y].mask, y

        path = shortest_path(START, target, neighbours, len(positions) + 1, self.budget)
        return None if path is None else self.spell(path)

    def _failing_attack(self, view: View, position: int, prefix: str,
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

    def _likeliest_slow_attack(self, view: View, position: int, prefix: str,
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

    def _endings(self, view: View, alive: set[int], before: str) -> tuple[list[str], bool]:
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

    def _distinct_extensions(self, view: View, alive: frozenset, context: str,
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
        context = before[-self.automaton.history:]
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
                commit: bool = False) -> float:
        """log2 of how much the automaton's run count grows when the number of
        pumps doubles. Runs of the automaton include every path the matcher
        can take, so a pump whose count stays linear here cannot hang it."""
        small = self._work(view, position, prefix, prefix + word * GROWTH_PUMPS, commit)[0]
        large = self._work(view, position, prefix, prefix + word * (2 * GROWTH_PUMPS), commit)[0]
        return math.log2(large / small) if small else 0.0

    def _work(self, view: View, position: int, prefix: str, subject: str,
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

    def _run(self, view: View, states: set[int], subject: str, start: int, stop: int,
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

    def _note(self, message: str) -> None:
        if message not in self.notes:
            self.notes.append(message)
