"""Glushkov automaton of a parsed pattern, with the facts backtracking depends on.

A Glushkov automaton has one state per character position of the pattern and
no empty moves, so a run of the automaton is a path the backtracking matcher
can walk, one character at a time. Three additions keep it faithful to
CPython's matcher:

* Parse counts. An edge remembers how many distinct parses lead from one
  position to the next without consuming a character (capped at 2: we only
  need "one" or "several"). After the parser has rewritten (a|a) into
  a(?:|), the two parses exist only as two empty paths; without counts the
  ambiguity, and a measured 25 s hang on 29 characters, would vanish.
* Gates. Each such path also records the zero-width assertions it crosses,
  so a simulation can evaluate them exactly on a concrete string, and a
  position counts as "the match may end here" only if some path to the end
  crosses no assertion at all.
* Scopes. Every position and every edge records the atomic groups,
  possessive repeats and lookarounds it lies in, because the matcher never
  re-enters those to try another parse once they have succeeded.
"""
from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass
from functools import lru_cache, reduce

from . import syntax
from .syntax import (Alt, Assertion, Atomic, Backref, Char, CharSet, Conditional, Group,
                     Look, Parsed, Repeat, Seq, render)

START = 0                    # the state before the first character
TOP_SCOPE = 0                # the scope of the whole pattern
REPEAT_EXPANSION_LIMIT = 16  # x{m,n} is unrolled into copies up to this bound
REQUIRED_COPIES_LIMIT = 128  # x{m,} keeps up to this many required copies
MAX_POSITIONS = 20_000
MAX_EDGES = 200_000
MAX_GATE_SETS = 8
LOOKAROUND_KINDS = ("lookahead", "lookbehind")
SEARCH_SCAN = "the search scan (re.search tries every start: an implicit (?s:.)*? in front)"

# One sample of each kind of character a category or a negated class can
# contain, so that two predicates that overlap only away from the pattern's
# own literals still share a sample.
_COMMON_SAMPLES = ("a0A_!-.@/ \t\n\r\x0b\x0c\x1c\x85\xa0\u2028\u3000\xe9\xdf\u017f\u212a"
                   "\u0130\u0131\xb2\u0663\u2160\u03a9\x00\x7f\uffff\U0001f600")
_WITNESS_SCAN = 64


class BudgetExceeded(Exception):
    """The analysis ran out of time or size; nothing may be claimed safe."""


class Budget:
    """One wall-clock deadline shared by every stage, so that no input can make
    the analyser itself hang: a ReDoS checker that hangs is the worst bug."""

    def __init__(self, seconds: float) -> None:
        self.deadline = time.monotonic() + seconds

    def check(self) -> None:
        if time.monotonic() > self.deadline:
            raise BudgetExceeded("time")


@dataclass(frozen=True)
class Paths:
    """The ways to get between two points of the pattern without consuming a
    character. ways pairs each set of assertions crossed (empty = none) with
    the number of parses that cross exactly those, capped at 2: we only need
    to tell one parse from several."""
    ways: frozenset

    @staticmethod
    def of(ways: dict) -> Paths:
        return Paths(frozenset(_capped(ways).items()))

    @property
    def count(self) -> int:
        return min(2, sum(n for _, n in self.ways))

    @property
    def free(self) -> bool:
        """Some parse crosses no assertion at all."""
        return any(not gates for gates, _ in self.ways)

    @property
    def gates(self) -> frozenset:
        return frozenset().union(*(gates for gates, _ in self.ways))

    def then(self, other: Paths) -> Paths:
        return _then(self, other)

    def plus(self, other: Paths) -> Paths:
        ways = dict(self.ways)
        for gates, n in other.ways:
            ways[gates] = min(2, ways.get(gates, 0) + n)
        return Paths.of(ways)

    def committed(self) -> Paths:
        """An atomic group keeps the first parse that succeeds, so several
        internal parses look like one from outside."""
        return Paths(frozenset((gates, 1) for gates, _ in self.ways))

    def passing(self, holds: Callable[[object], bool]) -> int:
        """How many parses get past their assertions, given whether each holds."""
        return min(2, sum(n for gates, n in self.ways if all(holds(g) for g in gates)))


@lru_cache(maxsize=4096)
def _then(first: Paths, second: Paths) -> Paths:
    """Paths one after the other. Cached: nearly every pair is FREE x FREE,
    and long patterns make hundreds of thousands of these."""
    ways = {}
    for gates_a, n_a in first.ways:
        for gates_b, n_b in second.ways:
            key = gates_a | gates_b
            ways[key] = min(2, ways.get(key, 0) + n_a * n_b)
    return Paths.of(ways)


FREE = Paths(frozenset({(frozenset(), 1)}))


def gated(gate: str) -> Paths:
    return Paths(frozenset({(frozenset({gate}), 1)}))


def _capped(ways: dict) -> dict:
    """Bound the bookkeeping. Past MAX_GATE_SETS, keep the free parses and fold
    the rest into one unknown assertion, which simulation lets pass: an
    over-approximation, never a reason to call anything safe."""
    if len(ways) <= MAX_GATE_SETS:
        return ways
    folded = {frozenset({syntax.UNKNOWN}): min(2, sum(n for g, n in ways.items() if g))}
    if frozenset() in ways:
        folded[frozenset()] = ways[frozenset()]
    return folded


def _possible(paths: Paths, from_start: bool, char_follows: bool) -> Paths | None:
    r"""Drop parses whose assertions cannot pass where the path sits: \A after
    a consumed character, \Z with a character still to read."""
    kept = {gates: n for gates, n in paths.ways
            if (from_start or syntax.START not in gates)
            and not (char_follows and syntax.STRICT_END in gates)}
    if len(kept) == len(paths.ways):
        return paths
    return Paths.of(kept) if kept else None


@dataclass(frozen=True)
class LookGate:
    """A lookaround as an assertion: its body is an island of positions in
    scope, run from the current index (lookahead) or from width characters
    before it (lookbehind)."""
    scope: int
    ahead: bool
    negative: bool
    width: int


@dataclass(frozen=True)
class Position:
    mask: int                    # the characters it matches, as a bit set over NFA.alphabet
    text: str                    # the predicate as written
    loops: tuple[str, ...]       # enclosing unbounded repeats, outermost first
    scopes: tuple[int, ...]      # enclosing scopes, from TOP_SCOPE down


@dataclass(frozen=True)
class Scope:
    kind: str                    # "top", "atomic", "lookahead" or "lookbehind"
    text: str
    path: tuple[int, ...]        # scope ids from TOP_SCOPE down to this one


@dataclass
class NFA:
    alphabet: tuple[str, ...]    # one representative per class of characters, most readable first
    positions: list[Position]
    edges: list[dict[int, dict[int, Paths]]]     # edges[x][y][scope that made the edge]
    final: dict[int, Paths]                      # positions where the whole pattern may end
    scopes: list[Scope]
    scope_entry: dict[int, dict[int, Paths]]     # first positions of an atomic/lookaround body
    scope_exit: dict[int, dict[int, Paths]]      # last positions of that body
    scope_empty: dict[int, Paths | None]         # that body's empty parses
    search_scan: int | None
    ascii_only: bool
    exact: bool                  # simulation decides membership exactly (no approximation was made)
    history: int                 # characters before an index that an assertion there can read
    notes: tuple[str, ...]

    def __post_init__(self) -> None:
        self._bit = {ch: 1 << i for i, ch in enumerate(self.alphabet)}
        self._universes: dict[int, frozenset[int]] = {}
        self._island_edges: dict[tuple[int, int], list[tuple[int, Paths]]] = {}
        self._lookaround_results: dict[tuple, bool] = {}

    def bit(self, ch: str) -> int:
        return self._bit.get(ch, 0)

    def char(self, mask: int) -> str:
        """The most readable character in mask (the alphabet is sorted that way)."""
        return self.alphabet[(mask & -mask).bit_length() - 1]

    def universe(self, scope: int) -> frozenset[int]:
        """Positions one backtracking search can stand on: those inside scope,
        except the bodies of lookarounds nested in it, which run as their own
        searches and never consume characters for the enclosing one."""
        if scope not in self._universes:
            path = self.scopes[scope].path
            self._universes[scope] = frozenset(
                x for x, pos in enumerate(self.positions) if self._within(pos.scopes, path))
        return self._universes[scope]

    def _within(self, scopes: tuple[int, ...], path: tuple[int, ...]) -> bool:
        if scopes[:len(path)] != path:
            return False
        return all(self.scopes[s].kind not in LOOKAROUND_KINDS for s in scopes[len(path):])

    def allows_prefix(self, scope: int) -> frozenset[int]:
        """Positions a string may pass through on its way into scope: the main
        pattern plus the lookarounds that enclose scope."""
        enclosing = set(self.scopes[scope].path)
        return frozenset(x for x, pos in enumerate(self.positions)
                         if all(self.scopes[s].kind not in LOOKAROUND_KINDS or s in enclosing
                                for s in pos.scopes))

    def lookaheads_within(self, scope: int) -> list[int]:
        """Lookahead scopes nested in scope at any depth, except inside a lookbehind."""
        path = self.scopes[scope].path
        return [s for s, inner in enumerate(self.scopes)
                if inner.kind == "lookahead" and s != scope and inner.path[:len(path)] == path
                and all(self.scopes[t].kind != "lookbehind" for t in inner.path[len(path):])]

    def parses(self, paths: Paths, subject: str, index: int) -> int:
        """How many of paths get past their assertions at index of subject."""
        return paths.passing(lambda gate: self.holds(gate, subject, index))

    def holds(self, gate, subject: str, index: int) -> bool:
        """Exact meaning of an assertion at index of subject; lookarounds are
        evaluated by running their body (cached: the same question comes back
        for every run that reaches the index)."""
        if not isinstance(gate, LookGate):
            return syntax.gate_holds(gate, subject, index, self.ascii_only)
        key = (gate, subject, index)
        if key not in self._lookaround_results:
            start = index if gate.ahead else index - gate.width
            matched = start >= 0 and self._body_matches(
                gate.scope, subject, start, None if gate.ahead else index)
            self._lookaround_results[key] = matched != gate.negative
        return self._lookaround_results[key]

    def _body_matches(self, scope: int, subject: str, start: int, end: int | None) -> bool:
        """Does the body of a lookaround match subject from start (to exactly end,
        for a lookbehind; to anywhere, for a lookahead)? A set-of-positions
        simulation, linear in the text, so evaluating it cannot hang either."""
        empty = self.scope_empty[scope]
        if empty is not None and end in (None, start) and self.parses(empty, subject, start):
            return True
        if start >= len(subject):
            return False
        bit = self.bit(subject[start])
        states = {y for y, paths in self.scope_entry[scope].items()
                  if self.positions[y].mask & bit and self.parses(paths, subject, start)}
        exits = self.scope_exit[scope]
        for index in range(start + 1, len(subject) + 1):
            if not states or (end is not None and index > end):
                return False
            if end in (None, index) and any(
                    x in exits and self.parses(exits[x], subject, index) for x in states):
                return True
            if index == len(subject):
                return False
            bit = self.bit(subject[index])
            states = {y for x in states for y, paths in self._body_edges(scope, x)
                      if self.positions[y].mask & bit and self.parses(paths, subject, index)}
        return False

    def _body_edges(self, scope: int, x: int) -> list[tuple[int, Paths]]:
        if (scope, x) not in self._island_edges:
            inside = self.universe(scope)
            self._island_edges[scope, x] = [
                (y, reduce(Paths.plus, (p for s, p in by_scope.items()
                                        if scope in self.scopes[s].path)))
                for y, by_scope in self.edges[x].items()
                if y in inside and any(scope in self.scopes[s].path for s in by_scope)]
        return self._island_edges[scope, x]


def build(parsed: Parsed, search: bool, budget: Budget) -> NFA:
    """The automaton of parsed; with search=True a looping scan state stands in
    front of the pattern, the way re.search tries every start position."""
    builder = _Builder(_alphabet(_charsets(parsed.root)), budget)
    return builder.finish(builder.fragment(parsed.root), search, parsed.ascii_only)


def _charsets(root) -> set[CharSet]:
    found, stack = set(), [root]
    while stack:
        node = stack.pop()
        if isinstance(node, Char):
            found.add(node.charset)
        elif isinstance(node, Seq):
            stack.extend(node.parts)
        elif isinstance(node, Alt):
            stack.extend(node.options)
        elif isinstance(node, (Group, Repeat, Atomic, Look)):
            stack.append(node.body)
        elif isinstance(node, Conditional):
            stack.extend(n for n in (node.yes, node.no) if n is not None)
    return found


def _alphabet(charsets: set[CharSet]) -> tuple[str, ...]:
    r"""A finite alphabet that decides every intersection the analysis needs.

    Characters between two consecutive sample points answer every literal and
    range test the same way, so one per interval is enough for those; the
    common samples and the per-range witnesses cover \d, \s, \w and their
    negations. Sorted most readable first, so attack strings read "aaa!"
    rather than "\x00\x00\x00\x85".
    """
    points = {ord(c) for c in _COMMON_SAMPLES}
    categories = set()
    for charset in charsets:
        points |= charset.sample_points()
        categories |= charset.categories()
    for charset in charsets:
        for lo, hi in charset.ranges():
            points |= _category_witnesses(lo, hi, categories)
    return tuple(sorted((chr(p) for p in points), key=_readability))


def _category_witnesses(lo: int, hi: int, categories: set[str]) -> set[int]:
    r"""Near each end of a range, one character inside and one outside each
    category, so that e.g. [\u0100-\u0200] and \w are seen to overlap."""
    found = set()
    window = list(range(lo, min(hi, lo + _WITNESS_SCAN) + 1))
    window += range(max(lo, hi - _WITNESS_SCAN), hi + 1)
    for name in categories:
        for wanted in (True, False):
            for ascii_only in (True, False):
                hit = next((cp for cp in window
                            if syntax.in_category(name, chr(cp), ascii_only) == wanted), None)
                if hit is not None:
                    found.add(hit)
    return found


def _readability(ch: str) -> tuple[int, int]:
    if "a" <= ch <= "z":
        rank = 0
    elif "0" <= ch <= "9":
        rank = 1
    elif "A" <= ch <= "Z":
        rank = 2
    elif ch.isascii() and ch.isprintable() and ch != " ":
        rank = 3
    elif ch == " ":
        rank = 4
    elif ch.isprintable():
        rank = 5
    else:
        rank = 6
    return rank, ord(ch)


@dataclass
class _Fragment:
    """Glushkov sets of a sub-pattern: positions that can come first and last
    (with the empty paths before / after them) and its empty parses, if any."""
    first: dict[int, Paths]
    last: dict[int, Paths]
    empty: Paths | None


def _merged(a: dict[int, Paths], b: dict[int, Paths]) -> dict[int, Paths]:
    out = dict(a)
    for x, paths in b.items():
        out[x] = out[x].plus(paths) if x in out else paths
    return out


def _extended(entries: dict[int, Paths], paths: Paths | None) -> dict[int, Paths]:
    if paths is None:
        return {}
    return {x: entry.then(paths) for x, entry in entries.items()}


def _optional(fragment: _Fragment) -> _Fragment:
    """fragment or nothing. With a nullable body the matcher tries the tail
    after an empty pass and again after skipping, so both empty parses count."""
    empty = FREE if fragment.empty is None else FREE.plus(fragment.empty)
    return _Fragment(fragment.first, fragment.last, empty)


def _committed(fragment: _Fragment) -> _Fragment:
    return _Fragment({x: p.committed() for x, p in fragment.first.items()},
                     {x: p.committed() for x, p in fragment.last.items()},
                     fragment.empty.committed() if fragment.empty else None)


class _Builder:
    """Builds positions and edges bottom-up over the node tree."""

    def __init__(self, alphabet: tuple[str, ...], budget: Budget) -> None:
        self.alphabet = alphabet
        self.budget = budget
        self.positions: list[Position] = []
        self.edges: list[dict[int, dict[int, Paths]]] = []
        self.edge_count = 0
        self.scopes = [Scope("top", "", (TOP_SCOPE,))]
        self.scope_stack = [TOP_SCOPE]
        self.scope_entry: dict[int, dict[int, Paths]] = {}
        self.scope_exit: dict[int, dict[int, Paths]] = {}
        self.scope_empty: dict[int, Paths | None] = {}
        self.loops: list[str] = []
        self.notes: list[str] = []
        self.masks: dict[CharSet, int] = {}
        self.exact = True
        self.history = 1
        self._position(0, "", ())

    def _position(self, mask: int, text: str, loops: tuple[str, ...]) -> int:
        if len(self.positions) >= MAX_POSITIONS:
            raise BudgetExceeded("size")
        scopes = self.scopes[self.scope_stack[-1]].path
        self.positions.append(Position(mask, text, loops, scopes))
        self.edges.append({})
        return len(self.positions) - 1

    def _mask(self, charset: CharSet) -> int:
        if charset not in self.masks:
            self.masks[charset] = sum(1 << i for i, ch in enumerate(self.alphabet)
                                      if charset.matches(ch))
        return self.masks[charset]

    def link(self, last: dict[int, Paths], first: dict[int, Paths]) -> None:
        """Add an edge from every position that can end the left part to every
        position that can start the right part, tagged with the current scope."""
        scope = self.scope_stack[-1]
        for x, before in last.items():
            self.budget.check()
            for y, after in first.items():
                paths = _possible(before.then(after), x == START, char_follows=True)
                if paths is not None:
                    self._add_edge(x, y, scope, paths)

    def _add_edge(self, x: int, y: int, scope: int, paths: Paths) -> None:
        by_scope = self.edges[x].setdefault(y, {})
        if not by_scope:
            self.edge_count += 1
            if self.edge_count > MAX_EDGES:
                raise BudgetExceeded("size")
        by_scope[scope] = by_scope[scope].plus(paths) if scope in by_scope else paths

    def fragment(self, node) -> _Fragment:
        self.budget.check()
        if isinstance(node, Char):
            x = self._position(self._mask(node.charset), node.charset.text, tuple(self.loops))
            return _Fragment({x: FREE}, {x: FREE}, None)
        if isinstance(node, Seq):
            return self._sequence([self.fragment(part) for part in node.parts])
        if isinstance(node, Alt):
            return self._alternation([self.fragment(option) for option in node.options])
        if isinstance(node, Group):
            return self.fragment(node.body)
        if isinstance(node, Repeat):
            return self._repeat(node)
        if isinstance(node, Atomic):
            return self._atomic(node.body, render(node))
        if isinstance(node, Look):
            return self._lookaround(node)
        if isinstance(node, Assertion):
            return _Fragment({}, {}, gated(node.gate))
        if isinstance(node, Backref):
            self.exact = False
            return _Fragment({}, {}, gated(syntax.UNKNOWN))
        if isinstance(node, Conditional):
            self.exact = False   # both branches are allowed: a superset of what can match
            return self.fragment(Alt((node.yes, Seq(()) if node.no is None else node.no)))
        raise TypeError(f"unexpected node {node!r}")

    def _sequence(self, fragments: list[_Fragment]) -> _Fragment:
        result = _Fragment({}, {}, FREE)
        for right in fragments:
            self.link(result.last, right.first)
            result = _Fragment(_merged(result.first, _extended(right.first, result.empty)),
                               _merged(right.last, _extended(result.last, right.empty)),
                               result.empty.then(right.empty)
                               if result.empty and right.empty else None)
        return result

    def _alternation(self, fragments: list[_Fragment]) -> _Fragment:
        first, last, empty = {}, {}, None
        for option in fragments:
            first, last = _merged(first, option.first), _merged(last, option.last)
            if option.empty is not None:
                empty = option.empty if empty is None else empty.plus(option.empty)
        return _Fragment(first, last, empty)

    def _repeat(self, node: Repeat) -> _Fragment:
        if node.kind == "possessive":   # x*+ is exactly (?>x*)
            return self._atomic(Repeat(node.body, node.lo, node.hi, "greedy"), render(node))
        lo = node.lo
        if lo > REQUIRED_COPIES_LIMIT or (node.hi or 0) > REPEAT_EXPANSION_LIMIT:
            self.exact = False
        if lo > REQUIRED_COPIES_LIMIT:
            # Required copies are kept up to a high limit because attack prefixes
            # are spelled from them: x{44,88} needs 44 characters before any pump.
            self._note(f"{render(node)}: more than {REQUIRED_COPIES_LIMIT} required repetitions "
                       f"are analysed as {REQUIRED_COPIES_LIMIT} (fewer copies hide no loop)")
            lo = REQUIRED_COPIES_LIMIT
        if node.hi is None or node.hi > REPEAT_EXPANSION_LIMIT:
            if node.hi is not None:
                self._note(f"{render(node)}: bounds above {REPEAT_EXPANSION_LIMIT} are analysed as "
                           f"unbounded, so a pump may stop growing after {node.hi} repetitions")
            return self._unbounded(node, lo)
        return self._bounded(node.body, lo, node.hi)

    def _unbounded(self, node: Repeat, lo: int) -> _Fragment:
        """x{lo,}: lo - 1 plain copies, then one copy that loops back on itself.

        The loop edge links the body's ends to its starts, so iterations are
        joined only through consumed characters: sre stops a repeat after an
        iteration that matched nothing, so empty parses never loop."""
        fragments = [self.fragment(node.body) for _ in range(max(lo, 1) - 1)]
        self.loops.append(render(node))
        loop = self.fragment(node.body)
        self.loops.pop()
        self.link(loop.last, loop.first)
        fragments.append(loop if lo > 0 else _optional(loop))
        return self._sequence(fragments)

    def _bounded(self, body, lo: int, hi: int) -> _Fragment:
        """x{lo,hi}: lo copies, then nested optionals x(x(x)?)?)? so that the
        optional copies have one parse per count, as in the matcher."""
        fragments = [self.fragment(body) for _ in range(lo)]
        optional = None
        for _ in range(hi - lo):
            inner = self.fragment(body)
            if optional is not None:
                inner = self._sequence([inner, optional])
            optional = _optional(inner)
        if optional is not None:
            fragments.append(optional)
        return self._sequence(fragments)

    def _atomic(self, body, text: str) -> _Fragment:
        scope = self._open_scope("atomic", text)
        fragment = self.fragment(body)
        self._close_scope(scope, fragment)
        return _committed(fragment)

    def _lookaround(self, node: Look) -> _Fragment:
        """A lookaround's body becomes an island of positions, and the main
        pattern goes on through a gate that simulation evaluates by running
        that island. A lookahead's island is also entered from where it
        stands, so that pumps inside its body get a prefix.

        Evaluation is exact only if the body is: an atomic group inside it
        (its first success may not be the one simulation finds), a
        backreference or an approximated repeat make the gate an unknown one,
        which passes everywhere, as before."""
        outer_exact, self.exact = self.exact, True
        first_scope = len(self.scopes)
        scope = self._open_scope("lookahead" if node.ahead else "lookbehind", render(node))
        body = self.fragment(node.body)
        self._close_scope(scope, body)
        evaluable = self.exact and all(s.kind != "atomic" for s in self.scopes[first_scope:])
        self.exact = outer_exact and evaluable
        if evaluable:
            gate = LookGate(scope, node.ahead, node.negative, node.width)
            self.history = max(self.history, node.width)
        else:
            gate = syntax.UNKNOWN
            self._note(f"{render(node)} holds an atomic group, a backreference or an "
                       f"approximated repeat, so it is assumed to pass everywhere")
        first = _committed(body).first if node.ahead else {}
        return _Fragment(first, {}, gated(gate))

    def _open_scope(self, kind: str, text: str) -> int:
        scope = len(self.scopes)
        self.scopes.append(Scope(kind, text, self.scopes[self.scope_stack[-1]].path + (scope,)))
        self.scope_stack.append(scope)
        return scope

    def _close_scope(self, scope: int, body: _Fragment) -> None:
        self.scope_stack.pop()
        self.scope_entry[scope] = dict(body.first)
        self.scope_exit[scope] = dict(body.last)
        self.scope_empty[scope] = body.empty

    def _note(self, message: str) -> None:
        if message not in self.notes:
            self.notes.append(message)

    def finish(self, root: _Fragment, search: bool, ascii_only: bool) -> NFA:
        starts = {START: FREE}
        scan = None
        if search:
            scan = self._position((1 << len(self.alphabet)) - 1, "(?s:.)", (SEARCH_SCAN,))
            self.link({START: FREE}, {scan: FREE})
            self.link({scan: FREE}, {scan: FREE})
            starts[scan] = FREE
        self.link(starts, root.first)
        final = dict(root.last)
        if root.empty is not None:
            final.update({x: root.empty for x in starts})
        final = {x: kept for x, paths in final.items()
                 if (kept := _possible(paths, x == START, char_follows=False)) is not None}
        return NFA(self.alphabet, self.positions, self.edges, final, self.scopes,
                   self.scope_entry, self.scope_exit, self.scope_empty, scan, ascii_only,
                   self.exact and not self._uses_unknown_gates(final), self.history,
                   tuple(self.notes))

    def _uses_unknown_gates(self, final: dict[int, Paths]) -> bool:
        """Backreferences and lookarounds that cannot be evaluated become
        assertions that simulation lets pass, so with any of them a simulated
        match may not be a real one."""
        everywhere = [p for targets in self.edges for by_scope in targets.values()
                      for p in by_scope.values()] + list(final.values())
        return any(syntax.UNKNOWN in p.gates for p in everywhere)
