r"""Glushkov automaton of a parsed pattern, with the facts backtracking depends on.

What it computes: from the node tree of syntax.py, an automaton with one
state per character position of the pattern (plus a start state, and under
re.search a scan state that loops on any character in front of the pattern).
See docs/DESIGN.md, "nfa.py and paths.py: the automaton".

Algorithm, in plain words: the Glushkov (position) construction, built bottom
up over the tree. Every sub-pattern gets its first positions, its last
positions and whether it can match empty; a sequence links the last
positions of one part to the first positions of the next, a loop links its
own last positions back to its first ones. A position automaton has no empty
moves, so a run of it is a path the backtracking matcher can walk, one
character at a time. Counted repeats x{m,n} are unrolled into copies up to
REPEAT_EXPANSION_LIMIT and otherwise become a loop with their bound
recorded; an alternation of plain words becomes a prefix tree whose common
endings are shared too.

Three additions keep it faithful to CPython's matcher:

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

References: V. M. Glushkov, "The abstract theory of automata", Russian
Mathematical Surveys 16 (1961), and G. Berry and R. Sethi, "From regular
expressions to deterministic automata", TCS 48 (1986), for the construction.
The parse counts, gates and scopes are this project's additions. The empty
paths with their counts and gates are paths.Paths; the characters the
automaton reads are the samples of alphabet.py.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from functools import reduce

from . import syntax
from .alphabet import alphabet
from .budget import Budget, BudgetExceeded
from .notes import Notes
from .paths import FREE, Paths, gated, possible
from .syntax import (GREEDY, POSSESSIVE, Alt, Assertion, Atomic, Backref, Char, CharSet,
                     Conditional, Group, Look, Parsed, Repeat, Seq, render)

START = 0                    # the state before the first character
TOP_SCOPE = 0                # the scope of the whole pattern
REPEAT_EXPANSION_LIMIT = 16  # x{m,n} is unrolled into copies up to this bound
REQUIRED_COPIES_LIMIT = 128  # x{m,} keeps up to this many required copies
COARSE_LIMIT = 1             # both limits in the coarse automaton (see build)
# Size caps: an automaton past them is not analysed (the work limit would
# stop it anyway, but these stop it before memory does).
MAX_POSITIONS = 20_000
MAX_EDGES = 200_000
MAX_UNROLLED = 256           # positions a bounded repeat may unroll into before it is a loop
# Scope.kind: the whole pattern, an atomic group or possessive repeat, a lookaround body
TOP, ATOMIC, LOOKAHEAD, LOOKBEHIND = "top", "atomic", "lookahead", "lookbehind"
LOOKAROUND_KINDS = (LOOKAHEAD, LOOKBEHIND)
SEARCH_SCAN = "re.search retrying at every start position"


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
    # where the character is in NFA.pattern_text (start, end); None for the start and scan
    span: tuple[int, int] | None = None
    # where each enclosing unbounded repeat is in NFA.pattern_text, as loops
    loop_places: tuple[tuple[int, int] | None, ...] = ()


@dataclass(frozen=True)
class Scope:
    kind: str                    # TOP, ATOMIC, LOOKAHEAD or LOOKBEHIND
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
    history: int                 # characters a lookbehind reads (0: no lookbehind)
    assertions: bool             # some path crosses an assertion (else counting runs is exact)
    conditional: frozenset[int]  # positions inside a conditional (?(1)...): no pump crosses them
    min_width: int               # fewest characters a match needs; sre refuses shorter inputs
    notes: tuple[str, ...]
    # loops (by their text in Position.loops) that are counted repeats x{m,n}
    # built as unbounded, with their n: a pump in them stops growing there
    loop_bounds: dict[str, int] = field(default_factory=dict)
    # For explaining a pump (why.py): the pattern as Python's parser reads it,
    # and for each edge (x, y) what made it: the loop whose round it starts
    # again (its place in pattern_text, or its text when it has none) or None
    # for any other link, with the parses each gave (capped at 2).
    pattern_text: str = ""
    source: str = ""                 # the pattern as written (set by ambiguity.analyse)
    flags: int = 0                   # its flags, inline ones included
    edge_sources: dict[tuple[int, int], dict] = field(default_factory=dict)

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
                if inner.kind == LOOKAHEAD and s != scope and inner.path[:len(path)] == path
                and all(self.scopes[t].kind != LOOKBEHIND for t in inner.path[len(path):])]

    def parses(self, paths: Paths, subject: str, index: int, known: int | None = None,
               undecided: bool = False) -> int:
        """How many of paths get past their assertions at index of subject.

        known, when given, is how much of subject is real text: what follows
        is not chosen yet. A lookahead that would have to read past it is
        undecided, and counts as the undecided argument says: True to keep
        every way that might pass (a prefix being built), False to count only
        what surely passes (deciding that a match surely succeeds)."""
        if not paths.gates:
            return paths.count
        return paths.passing(lambda gate: self.holds(gate, subject, index, known, undecided))

    def holds(self, gate, subject: str, index: int, known: int | None = None,
              undecided: bool = False) -> bool:
        """Exact meaning of an assertion at index of subject (see parses for
        known and undecided); lookarounds are evaluated by running their body
        (cached: the same question comes back for every run at the index)."""
        if not isinstance(gate, LookGate):
            return syntax.gate_holds(gate, subject, index, self.ascii_only)
        key = (gate, subject, index, known, undecided)
        if key not in self._lookaround_results:
            start = index if gate.ahead else index - gate.width
            matched = start >= 0 and self._body_matches(
                gate.scope, subject, start, None if gate.ahead else index, known, undecided)
            self._lookaround_results[key] = (undecided if matched is None
                                             else matched != gate.negative)
        return self._lookaround_results[key]

    def _body_matches(self, scope: int, subject: str, start: int, end: int | None,
                      known: int | None, undecided: bool) -> bool | None:
        """Does the body of a lookaround match subject from start (to exactly end,
        for a lookbehind; to anywhere, for a lookahead)? None when it would
        have to read past the known text to tell. A set-of-positions
        simulation, linear in the text, so evaluating it cannot hang either."""
        def passes(paths, at):
            return self.parses(paths, subject, at, known, undecided)

        limit = len(subject) if known is None else known
        empty = self.scope_empty[scope]
        if empty is not None and end in (None, start) and passes(empty, start):
            return True
        if start >= limit:
            return None if known is not None else False
        bit = self.bit(subject[start])
        states = {y for y, paths in self.scope_entry[scope].items()
                  if self.positions[y].mask & bit and passes(paths, start)}
        exits = self.scope_exit[scope]
        for index in range(start + 1, limit + 1):
            if not states or (end is not None and index > end):
                return False
            if end in (None, index) and any(x in exits and passes(exits[x], index)
                                            for x in states):
                return True
            if index == limit:
                return None if known is not None else False
            bit = self.bit(subject[index])
            states = {y for x in states for y, paths in self._body_edges(scope, x)
                      if self.positions[y].mask & bit and passes(paths, index)}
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


def build(parsed: Parsed, search: bool, budget: Budget, coarse: bool = False) -> NFA:
    """The automaton of parsed; with search=True a looping scan state stands in
    front of the pattern, the way re.search tries every start position. With
    coarse=True every counted repeat x{m,n} (n > 1) is a loop with at most
    one required copy, x+ or x*: a smaller automaton with at least the same
    parses, for when the exact one is too large to search."""
    text, spans = syntax.source_spans(parsed.root)
    builder = _Builder(alphabet(parsed.root), budget, coarse, spans)
    builder.pattern_text = text
    builder.source, builder.flags = parsed.source, parsed.flags
    return builder.finish(builder.fragment(parsed.root), search, parsed.ascii_only,
                          parsed.min_width)


def _unrolled_size(node) -> int:
    """Positions node takes once its bounded repeats are unrolled (an
    unbounded repeat counts once: it becomes a loop)."""
    if isinstance(node, Char):
        return 1
    if isinstance(node, (Seq, Alt)):
        return sum(_unrolled_size(part) for part in (node.parts if isinstance(node, Seq)
                                                     else node.options))
    if isinstance(node, (Group, Atomic, Look)):
        return _unrolled_size(node.body)
    if isinstance(node, Repeat):
        copies = max(node.lo, 1) if node.hi is None else min(node.hi, REPEAT_EXPANSION_LIMIT)
        return copies * _unrolled_size(node.body)
    if isinstance(node, Conditional):
        return sum(_unrolled_size(branch) for branch in (node.yes, node.no) if branch is not None)
    return 0


class _WordNode:
    """A letter of the prefix tree of a word list (see _Builder._word_list)."""
    __slots__ = ("text", "span", "ends", "children")

    def __init__(self, text: str, span: tuple[int, int] | None) -> None:
        self.text = text
        self.span = span                         # the first word's letter, when merged
        self.ends = 0                            # words that end with this letter
        self.children: dict[tuple[int, str], _WordNode] = {}  # next letters, by (mask, text)


def _words(node: Alt) -> list[tuple[Char, ...]] | None:
    """The options of an alternation as words of characters, if every option
    is a plain sequence of characters (keywords, say); else None."""
    words = []
    for option in node.options:
        parts = option.parts if isinstance(option, Seq) else (option,)
        if not all(isinstance(part, Char) for part in parts):
            return None
        words.append(tuple(parts))
    return words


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

    def __init__(self, alphabet: tuple[str, ...], budget: Budget, coarse: bool = False,
                 spans: dict[int, tuple[int, int]] | None = None) -> None:
        self.alphabet = alphabet
        self.budget = budget
        self.spans = spans or {}
        self.pattern_text = ""
        self.source, self.flags = "", 0
        self.loop_places: list[tuple[int, int] | None] = []
        self.edge_sources: dict[tuple[int, int], dict] = {}
        self.expansion_limit = COARSE_LIMIT if coarse else REPEAT_EXPANSION_LIMIT
        self.required_limit = COARSE_LIMIT if coarse else REQUIRED_COPIES_LIMIT
        self.positions: list[Position] = []
        self.edges: list[dict[int, dict[int, Paths]]] = []
        self.edge_count = 0
        self.scopes = [Scope(TOP, "", (TOP_SCOPE,))]
        self.scope_stack = [TOP_SCOPE]
        self.scope_entry: dict[int, dict[int, Paths]] = {}
        self.scope_exit: dict[int, dict[int, Paths]] = {}
        self.scope_empty: dict[int, Paths | None] = {}
        self.loops: list[str] = []
        self.loop_bounds: dict[str, int] = {}
        self.notes = Notes()
        self.masks: dict[CharSet, int] = {}
        self.exact = True
        self.history = 0
        self.conditional: set[int] = set()
        self._position(0, "", ())

    def _position(self, mask: int, text: str, loops: tuple[str, ...],
                  span: tuple[int, int] | None = None) -> int:
        if len(self.positions) >= MAX_POSITIONS:
            raise BudgetExceeded("size")
        scopes = self.scopes[self.scope_stack[-1]].path
        self.positions.append(Position(mask, text, loops, scopes, span, tuple(self.loop_places)))
        self.edges.append({})
        return len(self.positions) - 1

    def _mask(self, charset: CharSet) -> int:
        if charset not in self.masks:
            self.masks[charset] = sum(1 << i for i, ch in enumerate(self.alphabet)
                                      if charset.matches(ch))
        return self.masks[charset]

    def link(self, last: dict[int, Paths], first: dict[int, Paths], loop=None) -> None:
        """Add an edge from every position that can end the left part to every
        position that can start the right part, tagged with the current scope;
        loop names the loop whose next round the edge starts, if it does."""
        scope = self.scope_stack[-1]
        for x, before in last.items():
            self.budget.spend(1 + len(first))
            for y, after in first.items():
                paths = possible(before.then(after), x == START, char_follows=True)
                if paths is not None:
                    self._add_edge(x, y, scope, paths)
                    sources = self.edge_sources.setdefault((x, y), {})
                    sources[loop] = min(2, sources.get(loop, 0) + paths.count)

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
            x = self._position(self._mask(node.charset), node.charset.text, tuple(self.loops),
                               self.spans.get(id(node)))
            return _Fragment({x: FREE}, {x: FREE}, None)
        if isinstance(node, Seq):
            return self._sequence([self.fragment(part) for part in node.parts])
        if isinstance(node, Alt):
            words = _words(node)
            if words is not None:
                return self._word_list(words)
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
            if node.literal:
                # the group's one string: a superset of what the backreference
                # matches (the group may not have taken part), never a subset
                return self._sequence([self.fragment(char) for char in node.literal])
            return _Fragment({}, {}, gated(syntax.UNKNOWN))
        if isinstance(node, Conditional):
            return self._conditional(node)
        raise TypeError(f"unexpected node {node!r}")

    def _word_list(self, words: list[tuple[Char, ...]]) -> _Fragment:
        """An alternation of words, one character set per letter, as the
        smallest automaton with the same parses: words share the positions of
        a common beginning (a prefix tree), and of a common ending (two letters
        with the same character set, ending as many words and followed by the
        same positions, are one position).

        Why: keyword lists are common regexes, and as a flat alternation every
        word gets positions of its own. After "A" every word that starts with
        A is a run of its own, every word's last letter is a position of its
        own, and the pair search grows with the square of the list (150
        builtin names ran out of the work limit). Merging changes no count
        the analysis relies on: a string still has one parse per word it
        spells (a word listed twice, two), since merged positions have the
        same future, and the order of the words only decides which parse the
        matcher tries first, which no count depends on."""
        roots, empty = {}, 0
        for word in words:
            if not word:
                empty += 1
                continue
            level = roots
            for char in word:
                # by text too, so that k and the Kelvin sign stay two letters (why.py)
                node = level.setdefault((self._mask(char.charset), char.charset.text),
                                        _WordNode(char.charset.text, self.spans.get(id(char))))
                level = node.children
            node.ends += 1
        first, last = self._word_positions(roots)
        return _Fragment(first, last, Paths.of({frozenset(): min(2, empty)}) if empty else None)

    def _word_positions(self, roots: dict) -> tuple[dict[int, Paths], dict[int, Paths]]:
        """Positions for the prefix tree below roots, children before parents
        (walked without recursion: a word can be thousands of letters long),
        one per distinct (character set, words ended, positions next)."""
        scope = self.scope_stack[-1]
        shared: dict[tuple, int] = {}
        position_of: dict[int, int] = {}
        last: dict[int, Paths] = {}
        stack = [(mask, node, False) for (mask, _), node in roots.items()]
        while stack:
            self.budget.check()
            mask, node, children_done = stack.pop()
            if not children_done:
                stack.append((mask, node, True))
                stack.extend((m, child, False) for (m, _), child in node.children.items())
                continue
            following = frozenset(position_of[id(child)] for child in node.children.values())
            ends = min(2, node.ends)
            # the text too: k and the Kelvin sign match alike under IGNORECASE,
            # but an explanation (why.py) must not show one as the other
            key = (mask, node.text, ends, following)
            if key not in shared:
                x = shared[key] = self._position(mask, node.text, tuple(self.loops), node.span)
                for y in sorted(following):
                    self._add_edge(x, y, scope, FREE)
                    self.edge_sources.setdefault((x, y), {})[None] = 1
                if ends:
                    last[x] = Paths.of({frozenset(): ends})
            elif self.positions[shared[key]].span != node.span:
                # letters of several words share this position: no one place to show
                self.positions[shared[key]] = replace(self.positions[shared[key]], span=None)
            position_of[id(node)] = shared[key]
        return {position_of[id(node)]: FREE for node in roots.values()}, last

    def _conditional(self, node: Conditional) -> _Fragment:
        """Both branches are allowed (a superset of what can match), and every
        position created inside is marked: which branch runs depends on the
        input, so no pump may pass through them."""
        self.exact = False
        first = len(self.positions)
        fragment = self.fragment(Alt((node.yes, Seq(()) if node.no is None else node.no)))
        self.conditional.update(range(first, len(self.positions)))
        return fragment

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
        if node.kind == POSSESSIVE:   # x*+ is exactly (?>x*)
            return self._atomic(Repeat(node.body, node.lo, node.hi, GREEDY), render(node))
        lo = node.lo
        too_large = node.hi is not None and node.hi * _unrolled_size(node.body) > MAX_UNROLLED
        if lo > self.required_limit or (node.hi or 0) > self.expansion_limit or too_large:
            self.exact = False
        if lo > self.required_limit:
            # Required copies are kept up to a high limit because attack prefixes
            # are spelled from them: x{44,88} needs 44 characters before any pump.
            self.notes.add(f"{render(node)}: more than {self.required_limit} required "
                           f"repetitions are analysed as {self.required_limit} (fewer copies "
                           f"hide no loop)")
            lo = self.required_limit
        if node.hi is None or node.hi > self.expansion_limit or too_large:
            if node.hi is not None:
                self.notes.add(f"{render(node)}: bounds above {self.expansion_limit}, or a "
                               f"body too large to unroll {node.hi} times, are analysed as "
                               f"unbounded, so a pump may stop growing after {node.hi} "
                               f"repetitions")
            return self._unbounded(node, lo)
        return self._bounded(node.body, lo, node.hi)

    def _unbounded(self, node: Repeat, lo: int) -> _Fragment:
        """x{lo,}: lo - 1 plain copies, then one copy that loops back on itself.

        The loop edge links the body's ends to its starts, so iterations are
        joined only through consumed characters: sre stops a repeat after an
        iteration that matched nothing, so empty parses never loop."""
        fragments = [self.fragment(node.body) for _ in range(max(lo, 1) - 1)]
        text = render(node)
        place = self.spans.get(id(node))
        self.loops.append(text)
        self.loop_places.append(place)
        if node.hi is not None:
            self.loop_bounds[text] = node.hi
        loop = self.fragment(node.body)
        self.loops.pop()
        self.loop_places.pop()
        self.link(loop.last, loop.first, place or text)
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
        # Simulation does not know that the group keeps its first parse, so it
        # may find a match the matcher never reaches: it is not exact.
        self.exact = False
        scope = self._open_scope(ATOMIC, text)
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
        scope = self._open_scope(LOOKAHEAD if node.ahead else LOOKBEHIND, render(node))
        body = self.fragment(node.body)
        self._close_scope(scope, body)
        evaluable = self.exact and all(s.kind != ATOMIC for s in self.scopes[first_scope:])
        self.exact = outer_exact and evaluable
        if evaluable:
            gate = LookGate(scope, node.ahead, node.negative, node.width)
            self.history = max(self.history, node.width)
        else:
            gate = syntax.UNKNOWN
            self.notes.add(f"{render(node)} holds an atomic group, a backreference or an "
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

    def finish(self, root: _Fragment, search: bool, ascii_only: bool, min_width: int) -> NFA:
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
                 if (kept := possible(paths, x == START, char_follows=False)) is not None}
        return NFA(alphabet=self.alphabet, positions=self.positions, edges=self.edges,
                   final=final, scopes=self.scopes, scope_entry=self.scope_entry,
                   scope_exit=self.scope_exit, scope_empty=self.scope_empty, search_scan=scan,
                   ascii_only=ascii_only,
                   exact=self.exact and not self._uses_unknown_gates(final),
                   history=self.history,
                   assertions=any(p.gates for p in self._all_paths(final)),
                   conditional=frozenset(self.conditional), min_width=min_width,
                   notes=self.notes.as_tuple(), loop_bounds=dict(self.loop_bounds),
                   pattern_text=self.pattern_text, edge_sources=self.edge_sources,
                   source=self.source, flags=self.flags)

    def _all_paths(self, final: dict[int, Paths]) -> list[Paths]:
        return [p for targets in self.edges for by_scope in targets.values()
                for p in by_scope.values()] + list(final.values())

    def _uses_unknown_gates(self, final: dict[int, Paths]) -> bool:
        """Backreferences and lookarounds that cannot be evaluated become
        assertions that simulation lets pass, so with any of them a simulated
        match may not be a real one."""
        return any(syntax.UNKNOWN in p.gates for p in self._all_paths(final))
