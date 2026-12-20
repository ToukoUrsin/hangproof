r"""Turn a pattern into the tree that CPython's matcher actually runs.

Core design decision: hangproof has no regex parser of its own. It calls
CPython's (re._parser, the module re.compile uses), because that parser
rewrites patterns before the matcher sees them, and the rewrites decide
whether a pattern can backtrack:

* it factors common prefixes out of alternatives, so (a|a)* reaches the
  matcher as (a(?:|))* and its two parses hide in two empty alternatives;
* it merges single-character alternatives into one class, so (\d|\w)+
  becomes [\d\w]+, which has one parse per string and cannot blow up.

A tool with its own parser analyses a pattern Python never runs, and gets
both of these wrong. The price is a private module, which exists from
Python 3.11 on (it was sre_parse before); hence the 3.11 floor.

The tree below keeps only what backtracking depends on, with the flags
that change a node's meaning (IGNORECASE, ASCII, DOTALL, MULTILINE)
resolved into the node, so later stages never look at flags again.
"""
from __future__ import annotations

import _sre
import re
from contextlib import contextmanager
from dataclasses import dataclass
from functools import lru_cache
from re import _casefix, _parser
from re import _constants as sre

from .notes import Notes

# Zero-width assertions, named by the condition they test at one index of
# the subject string. The automaton treats them as gates on its edges.
START = "\\A"               # index 0 only (\A, and ^ without MULTILINE)
LINE_START = "^ (multiline)"
END = "$"                  # end, or just before a newline that ends the string
LINE_END = "$ (multiline)"
STRICT_END = "\\Z"
BOUNDARY = "\\b"
NON_BOUNDARY = "\\B"
UNKNOWN = "unknown"         # backreferences, and lookarounds we cannot evaluate: assumed to pass

# Repeat.kind
GREEDY, LAZY, POSSESSIVE = "greedy", "lazy", "possessive"

_ASCII_SPACE = " \t\n\r\f\v"
_CATEGORIES = {
    sre.CATEGORY_DIGIT: ("digit", False), sre.CATEGORY_NOT_DIGIT: ("digit", True),
    sre.CATEGORY_WORD: ("word", False), sre.CATEGORY_NOT_WORD: ("word", True),
    sre.CATEGORY_SPACE: ("space", False), sre.CATEGORY_NOT_SPACE: ("space", True),
}
CATEGORY_TEXT = {("digit", False): r"\d", ("digit", True): r"\D", ("word", False): r"\w",
                  ("word", True): r"\W", ("space", False): r"\s", ("space", True): r"\S"}


class InvalidPattern(ValueError):
    """The input is not a pattern that Python's re can compile."""


# Groups inside groups the analysis takes. Each level costs up to four stack
# frames in the recursive steps (conversion, the automaton's build, rendering),
# and Python stops at about 1000; real patterns stay far below this.
MAX_NESTING = 200


class NestingTooDeep(Exception):
    """A valid pattern nested deeper than MAX_NESTING: reported as unsupported."""


def is_word_char(ch: str, ascii_only: bool) -> bool:
    r"""What \w and \b mean by a word character, in sre's two modes."""
    if ascii_only:
        return ch.isascii() and (ch.isalnum() or ch == "_")
    return ch.isalnum() or ch == "_"


def in_category(name: str, ch: str, ascii_only: bool) -> bool:
    r"""sre's \d, \s and \w: str.isdecimal/isspace/isalnum are the same Unicode
    tables sre uses (Py_UNICODE_ISDECIMAL and friends)."""
    if name == "digit":
        return "0" <= ch <= "9" if ascii_only else ch.isdecimal()
    if name == "space":
        return ch in _ASCII_SPACE if ascii_only else ch.isspace()
    return is_word_char(ch, ascii_only)


def case_variants(ch: str, ascii_only: bool) -> set[str]:
    """Characters that IGNORECASE treats as equal to ch, exactly as sre does.

    sre does not use str.lower(): it lowers with the simple one-character
    mapping (_sre.unicode_tolower), under which U+0130 (dotted capital I)
    becomes "i" though "\u0130".lower() is two characters, and then adds
    the folds that mapping misses from re._casefix (s and the long s, k and
    the Kelvin sign). So ch's variants are every character whose simple
    lowercase is ch's, or one of those extra folds. Under ASCII only ASCII
    letters fold.
    """
    if ascii_only:
        return {ch, ch.lower(), ch.upper()} if ch.isascii() else {ch}
    lowered = _sre.unicode_tolower(ord(ch))
    folds = (lowered, *_casefix._EXTRA_CASES.get(lowered, ()))
    classes = _lowering_classes()
    return {ch} | {chr(cp) for fold in folds for cp in classes.get(fold, (fold,))}


@lru_cache(maxsize=1)
def _lowering_classes() -> dict[int, tuple[int, ...]]:
    """Each lowercase code point with every code point sre lowers to it.
    Built once per process (a pass over all code points, about 0.3 s), and
    only when a pattern uses IGNORECASE."""
    classes: dict[int, list[int]] = {}
    for cp in range(0x110000):
        lowered = _sre.unicode_tolower(cp)
        if lowered != cp:
            classes.setdefault(lowered, [lowered]).append(cp)
    return {lowered: tuple(members) for lowered, members in classes.items()}


@dataclass(frozen=True)
class CharSet:
    """A predicate on one character, with the flags that change it baked in.

    items are ("char", code point), ("range", low, high) or
    ("category", "digit" | "word" | "space", negated).
    """
    items: tuple[tuple, ...]
    negated: bool
    ignorecase: bool
    ascii_only: bool
    text: str

    def matches(self, ch: str) -> bool:
        """Asked of sre itself, compiled from this set alone: case folding,
        categories and ranges then behave exactly as in the matcher."""
        return _compiled(self).fullmatch(ch) is not None

    def sample_points(self) -> set[int]:
        """Code points at which this predicate can change its answer: every
        literal and range end, its neighbours and, under IGNORECASE, its case
        variants (every member's, for ranges short enough to walk)."""
        ends, members = set(), set()
        for item in self.items:
            if item[0] == "char":
                ends.add(item[1])
                members.add(item[1])
            elif item[0] == "range":
                ends.update((item[1], item[2]))
                if item[2] - item[1] <= _WALKED_RANGE:
                    members.update(range(item[1], item[2] + 1))
        points = {p for cp in ends for p in (cp - 1, cp, cp + 1)}
        if self.ignorecase:
            points.update(ord(v) for cp in members | ends
                          for v in case_variants(chr(cp), self.ascii_only))
        return {p for p in points if 0 <= p <= 0x10FFFF}

    def ranges(self) -> list[tuple[int, int]]:
        return [(item[1], item[2]) for item in self.items if item[0] == "range"]

    def categories(self) -> set[str]:
        return {item[1] for item in self.items if item[0] == "category"}


_WALKED_RANGE = 512


@lru_cache(maxsize=4096)
def _compiled(charset: CharSet) -> re.Pattern:
    """The set written back as a regular expression with its own flags."""
    flags = (re.IGNORECASE if charset.ignorecase else 0) | (re.ASCII if charset.ascii_only else 0)
    if not charset.items:
        return re.compile(r"(?s:.)" if charset.negated else r"[^\s\S]", flags)
    if len(charset.items) == 1 and charset.items[0][0] == "char" and not charset.negated:
        return re.compile(re.escape(chr(charset.items[0][1])), flags)
    parts = []
    for item in charset.items:
        if item[0] == "char":
            parts.append(re.escape(chr(item[1])))
        elif item[0] == "range":
            parts.append(f"{re.escape(chr(item[1]))}-{re.escape(chr(item[2]))}")
        else:
            parts.append(CATEGORY_TEXT[item[1], item[2]])
    return re.compile("[" + ("^" if charset.negated else "") + "".join(parts) + "]", flags)


@dataclass(frozen=True)
class Char:
    charset: CharSet


@dataclass(frozen=True)
class Seq:
    parts: tuple


@dataclass(frozen=True)
class Alt:
    options: tuple


@dataclass(frozen=True)
class Group:
    body: object
    index: int | None          # None for (?:...)


@dataclass(frozen=True)
class Repeat:
    body: object
    lo: int
    hi: int | None             # None = unbounded
    kind: str                  # GREEDY, LAZY or POSSESSIVE


@dataclass(frozen=True)
class Atomic:
    body: object


@dataclass(frozen=True)
class Look:
    body: object
    ahead: bool
    negative: bool
    width: int                 # characters a lookbehind reads (Python requires a fixed width)


@dataclass(frozen=True)
class Assertion:
    gate: str                  # one of the zero-width names above
    text: str


@dataclass(frozen=True)
class Backref:
    group: int
    # the group's characters, when it can only ever match that one string
    literal: tuple = ()


@dataclass(frozen=True)
class Conditional:
    group: int
    yes: object
    no: object | None


@dataclass(frozen=True)
class Parsed:
    root: object
    flags: int                 # global flags, inline ones included, as re sees them
    unsupported: tuple[str, ...]
    notes: tuple[str, ...]
    # The fewest characters any match needs (re._parser's getwidth): sre
    # refuses a shorter input, or a later start with fewer left, at once.
    min_width: int = 0
    source: str = ""           # the pattern as written, for showing spans against it

    @property
    def ascii_only(self) -> bool:
        return bool(self.flags & sre.SRE_FLAG_ASCII)


def parse(pattern: str, flags: int = 0) -> Parsed:
    """Parse with CPython's own parser; raise InvalidPattern if re would refuse it."""
    _require_compilable(pattern, flags)
    tree = _parser.parse(pattern, flags)
    depth = _nesting_depth(tree)
    if depth > MAX_NESTING:
        raise NestingTooDeep(f"groups nested {depth} deep: the analysis takes at most "
                             f"{MAX_NESTING} levels")
    converter = _Converter()
    root = converter.sequence(tree, tree.state.flags)
    return Parsed(root, tree.state.flags, converter.unsupported.as_tuple(),
                  converter.notes.as_tuple(), tree.getwidth()[0], pattern)


def _nesting_depth(tree) -> int:
    """How deep re._parser's tree nests, walked without recursion."""
    deepest, stack = 0, [(tree, 0)]
    while stack:
        subpattern, depth = stack.pop()
        deepest = max(deepest, depth)
        for op, av in subpattern:
            stack.extend((child, depth + 1) for child in _subpatterns(op, av))
    return deepest


def _subpatterns(op, av) -> list:
    """The parts of one re._parser item that are patterns of their own."""
    if op is sre.SUBPATTERN:
        return [av[3]]
    if op is sre.BRANCH:
        return list(av[1])
    if op in (sre.MAX_REPEAT, sre.MIN_REPEAT, sre.POSSESSIVE_REPEAT):
        return [av[2]]
    if op is sre.ATOMIC_GROUP:
        return [av]
    if op in (sre.ASSERT, sre.ASSERT_NOT):
        return [av[1]]
    if op is sre.GROUPREF_EXISTS:
        return [part for part in av[1:] if part is not None]
    return []


def charset_of(op, av, flags: int) -> CharSet:
    """The CharSet of one re._parser character item (LITERAL, NOT_LITERAL, ANY
    or IN) under flags: the one place that decides what such an item accepts."""
    return _Converter().charset(op, av, flags)


def _require_compilable(pattern: str, flags: int) -> None:
    """re.compile also runs checks the parser skips (look-behind width, for
    one), so a pattern counts as valid only if re.compile accepts it."""
    if not isinstance(pattern, str):
        raise InvalidPattern(f"expected a str pattern, got {type(pattern).__name__}")
    if not isinstance(flags, int):
        raise InvalidPattern(f"flags must be an int, got {type(flags).__name__}")
    try:
        re.compile(pattern, flags & ~re.DEBUG)   # DEBUG would print to stdout
    except re.error as err:
        where = f" at position {err.pos}" if err.pos is not None else ""
        raise InvalidPattern(f"{err.msg}{where}") from None
    except RecursionError:
        raise InvalidPattern("groups are nested too deeply for Python's re") from None
    except (ValueError, OverflowError, TypeError) as err:
        raise InvalidPattern(str(err)) from None


class _Converter:
    """Walks re._parser's (opcode, argument) lists and builds the node tree."""

    def __init__(self) -> None:
        self.unsupported = Notes()
        self.notes = Notes()
        self.fixed_groups: dict[int, tuple] = {}   # group number -> its only string, as Chars
        # inside an alternative, a repeat, a lookaround or a conditional, a
        # group may not take part in the match, and a backreference to it fails
        self.optional_depth = 0

    @contextmanager
    def _optional(self):
        self.optional_depth += 1
        try:
            yield
        finally:
            self.optional_depth -= 1

    def sequence(self, subpattern, flags: int):
        parts = tuple(self.item(op, av, flags) for op, av in subpattern)
        return parts[0] if len(parts) == 1 else Seq(parts)

    def item(self, op, av, flags: int):
        if op in (sre.LITERAL, sre.NOT_LITERAL, sre.ANY, sre.IN):
            return Char(self.charset(op, av, flags))
        if op is sre.BRANCH:
            with self._optional():
                return Alt(tuple(self.sequence(option, flags) for option in av[1]))
        if op is sre.SUBPATTERN:
            index, add_flags, del_flags, body = av
            group = Group(self.sequence(body, (flags | add_flags) & ~del_flags), index)
            fixed = _fixed_string(group.body)
            if index is not None and fixed and not self.optional_depth:
                self.fixed_groups[index] = fixed
            return group
        if op is sre.ATOMIC_GROUP:
            return Atomic(self.sequence(av, flags))
        if op in (sre.MAX_REPEAT, sre.MIN_REPEAT, sre.POSSESSIVE_REPEAT):
            with self._optional():
                return self.repeat(op, av, flags)
        if op is sre.AT:
            return self.anchor(av, flags)
        if op in (sre.ASSERT, sre.ASSERT_NOT):
            with self._optional():
                return self.lookaround(op, av, flags)
        if op is sre.GROUPREF:
            self.unsupported.add(f"backreference \\{av}: what it matches depends on the input")
            if av in self.fixed_groups:
                # (a)\1(b+)+$ is reached only through "aa": spelled as the group's
                # one string, the attack prefix gets past the backreference
                text = "".join(char.charset.text for char in self.fixed_groups[av])
                self.notes.add(f"\\{av} refers to a group that only ever matches {text!r}: "
                               f"attacks are spelled with that text in its place")
            return Backref(av, self.fixed_groups.get(av, ()))
        if op is sre.GROUPREF_EXISTS:
            group, yes, no = av
            self.unsupported.add(f"conditional (?({group})...): "
                                 f"which branch runs depends on the input")
            with self._optional():
                no_branch = self.sequence(no, flags) if no else None
                return Conditional(group, self.sequence(yes, flags), no_branch)
        self.unsupported.add(f"construct {op} is not analysed")
        return Assertion(UNKNOWN, str(op))

    def charset(self, op, av, flags: int) -> CharSet:
        ignorecase = bool(flags & sre.SRE_FLAG_IGNORECASE)
        ascii_only = bool(flags & sre.SRE_FLAG_ASCII)
        if op is sre.LITERAL:
            return CharSet((("char", av),), False, ignorecase, ascii_only, _char_text(av))
        if op is sre.NOT_LITERAL:
            return CharSet((("char", av),), True, ignorecase, ascii_only, f"[^{_char_text(av)}]")
        if op is sre.ANY:
            if flags & sre.SRE_FLAG_DOTALL:
                return CharSet((), True, False, ascii_only, "(?s:.)")
            return CharSet((("char", ord("\n")),), True, False, ascii_only, ".")
        return self.char_class(av, ignorecase, ascii_only)

    def char_class(self, av, ignorecase: bool, ascii_only: bool) -> CharSet:
        items, texts, negated = [], [], False
        for op, arg in av:
            if op is sre.NEGATE:
                negated = True
            elif op is sre.LITERAL:
                items.append(("char", arg))
                texts.append(_char_text(arg))
            elif op is sre.RANGE:
                items.append(("range", arg[0], arg[1]))
                texts.append(f"{_char_text(arg[0])}-{_char_text(arg[1])}")
            elif op is sre.CATEGORY:
                name, cat_negated = _CATEGORIES[arg]
                items.append(("category", name, cat_negated))
                texts.append(CATEGORY_TEXT[name, cat_negated])
            else:
                self.unsupported.add(f"character class item {op} is not analysed")
        if len(items) == 1 and items[0][0] == "category" and not negated:
            text = texts[0]
        else:
            text = "[" + ("^" if negated else "") + "".join(texts) + "]"
        return CharSet(tuple(items), negated, ignorecase, ascii_only, text)

    def repeat(self, op, av, flags: int) -> Repeat:
        lo, hi, body = av
        kind = {sre.MAX_REPEAT: GREEDY, sre.MIN_REPEAT: LAZY}.get(op, POSSESSIVE)
        return Repeat(self.sequence(body, flags), lo, None if hi == sre.MAXREPEAT else hi, kind)

    def anchor(self, at, flags: int) -> Assertion:
        multiline = bool(flags & sre.SRE_FLAG_MULTILINE)
        if at is sre.AT_BEGINNING:
            return Assertion(LINE_START if multiline else START, "^")
        if at is sre.AT_BEGINNING_STRING:
            return Assertion(START, "\\A")
        if at is sre.AT_END:
            return Assertion(LINE_END if multiline else END, "$")
        if at is sre.AT_END_STRING:
            return Assertion(STRICT_END, "\\Z")
        self.notes.add("\\b and \\B are assumed to pass while looking for pumps; "
                       "attack strings are then checked against their exact meaning")
        if at is sre.AT_BOUNDARY:
            return Assertion(BOUNDARY, "\\b")
        return Assertion(NON_BOUNDARY, "\\B")

    def lookaround(self, op, av, flags: int) -> Look:
        direction, body = av
        if direction == 1:
            self.notes.add("lookaheads run as separate atomic sub-matches: their bodies are "
                           "analysed on their own; while looking for pumps the main pattern "
                           "assumes they pass, and attack strings are then checked against "
                           "them exactly")
            width = 0
        else:
            self.notes.add("lookbehind bodies have a fixed width in Python, so they cost constant "
                           "time per try; while looking for pumps they are assumed to pass, and "
                           "attack strings are then checked against them exactly")
            width = body.getwidth()[0]
        return Look(self.sequence(body, flags), direction == 1, op is sre.ASSERT_NOT, width)


def _fixed_string(node) -> tuple:
    """node's Chars if it matches exactly one string (each a single literal
    character), else ()."""
    parts = node.parts if isinstance(node, Seq) else (node,)
    if parts and all(isinstance(part, Char) and len(part.charset.items) == 1
                     and part.charset.items[0][0] == "char" and not part.charset.negated
                     for part in parts):
        return parts
    return ()


def gate_holds(gate: str, subject: str, index: int, ascii_only: bool) -> bool:
    """Whether a zero-width assertion passes at index of subject (index is
    between subject[index - 1] and subject[index])."""
    at_end = index >= len(subject)
    if gate == START:
        return index == 0
    if gate == LINE_START:
        return index == 0 or subject[index - 1] == "\n"
    if gate == END:
        return at_end or (index == len(subject) - 1 and subject[index] == "\n")
    if gate == LINE_END:
        return at_end or subject[index] == "\n"
    if gate == STRICT_END:
        return at_end
    if gate in (BOUNDARY, NON_BOUNDARY):
        before = index > 0 and is_word_char(subject[index - 1], ascii_only)
        after = not at_end and is_word_char(subject[index], ascii_only)
        return (before != after) == (gate == BOUNDARY)
    return True


def _char_text(cp: int) -> str:
    ch = chr(cp)
    if ch == " ":
        return ch
    if ch.isprintable():
        return re.escape(ch)
    return repr(ch)[1:-1]


def render(node) -> str:
    """The node written back as a pattern: what Python's parser made of the
    input, which is what pump locations are reported in."""
    return _written(node, 0, None)


def source_spans(root) -> tuple[str, dict[int, tuple[int, int]]]:
    """The tree written back (render), and where in that text each Char and
    each Repeat node is, as (start, end) offsets keyed by the node's id."""
    spans: dict[int, tuple[int, int]] = {}
    return _written(root, 0, spans), spans


def _written(node, start: int, spans: dict | None) -> str:
    """render(node), written at offset start of the whole text; with spans,
    the spans of node's Char and Repeat nodes are recorded too."""
    text = _written_parts(node, start, spans)
    if spans is not None and isinstance(node, (Char, Repeat)):
        spans[id(node)] = (start, start + len(text))
    return text


def _written_parts(node, start: int, spans: dict | None) -> str:
    def joined(parts, separator=""):
        out = ""
        for index, (opener, part, closer) in enumerate(parts):
            if index:
                out += separator
            out += opener
            out += _written(part, start + len(out), spans)
            out += closer
        return out

    if isinstance(node, Char):
        return node.charset.text
    if isinstance(node, Seq):
        # an alternation inside a sequence is a group of its own in sre's tree
        return joined([("(?:", part, ")") if isinstance(part, Alt) else ("", part, "")
                       for part in node.parts])
    if isinstance(node, Alt):
        return joined([("", option, "") for option in node.options], "|")
    if isinstance(node, Group):
        return joined([("(?:" if node.index is None else "(", node.body, ")")])
    if isinstance(node, Repeat):
        wrapped = isinstance(node.body, (Seq, Alt, Repeat))
        return joined([("(?:" if wrapped else "", node.body, ")" if wrapped else "")]) \
            + _quantifier(node)
    if isinstance(node, Atomic):
        return joined([("(?>", node.body, ")")])
    if isinstance(node, Look):
        opener = ("(?" if node.ahead else "(?<") + ("!" if node.negative else "=")
        return joined([(opener, node.body, ")")])
    if isinstance(node, Assertion):
        return node.text
    if isinstance(node, Backref):
        return f"\\{node.group}"
    opener = f"(?({node.group})"
    if node.no is None:
        return joined([(opener, node.yes, ")")])
    # (?(1)yes|no): the bar sits between the branches inside one group
    return joined([(opener, node.yes, ""), ("", node.no, ")")], "|")


def _quantifier(node: Repeat) -> str:
    if (node.lo, node.hi) == (0, None):
        quantifier = "*"
    elif (node.lo, node.hi) == (1, None):
        quantifier = "+"
    elif (node.lo, node.hi) == (0, 1):
        quantifier = "?"
    elif node.lo == node.hi:
        quantifier = f"{{{node.lo}}}"
    else:
        quantifier = f"{{{node.lo},{'' if node.hi is None else node.hi}}}"
    return quantifier + {GREEDY: "", LAZY: "?", POSSESSIVE: "+"}[node.kind]
