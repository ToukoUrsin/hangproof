"""CPython's parse tree of a pattern as plain lists: parse it, walk it,
rebuild it, and ask which characters a one-character node accepts.

The fixer rewrites patterns and the generator walks them, so both need
re._parser's tree in a form that can be compared with == and rebuilt piece
by piece (re._parser.SubPattern can be neither). This is that form's one
home. The tree is taken after the parser's own rewrites (common prefixes of
alternatives factored out, single characters merged into classes), so it is
exactly what the matcher runs.

Character questions are answered by the engine's CharSet (syntax.py), which
asks sre itself, so case folding under IGNORECASE (the long s, the Kelvin
sign) and the Unicode categories are exactly the matcher's.
"""
from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from re import _constants as C
from re import _parser

from . import syntax
from .alphabet import alphabet

REPEATS = (C.MAX_REPEAT, C.MIN_REPEAT, C.POSSESSIVE_REPEAT)
SINGLE_CHARACTER_OPS = (C.LITERAL, C.NOT_LITERAL, C.ANY, C.IN)


@dataclass(frozen=True)
class Tree:
    """A parsed pattern as plain nested lists of (opcode, argument) pairs."""

    items: list
    flags: int          # in force at the top: the caller's, the inline ones and UNICODE
    inline_flags: int   # set by the pattern text itself, e.g. "(?i)"
    group_names: dict   # group number -> name, for (?P<name>...) groups
    source: str         # the pattern text the tree was parsed from
    caller_flags: int   # the flags it was parsed with


def parse_tree(pattern: str, flags: int = 0) -> Tree:
    """Parse with CPython's own parser; raises re.error for an invalid pattern."""
    parsed = _parser.parse(pattern, flags)
    state = parsed.state
    inline = state.flags & ~flags & ~C.SRE_FLAG_UNICODE
    names = {number: name for name, number in state.groupdict.items()}
    return Tree(_plain(parsed), state.flags, inline, names, pattern, flags)


def _plain(items) -> list:
    return [(op, _plain_argument(op, av)) for op, av in items]


def _plain_argument(op, av):
    if op is C.SUBPATTERN:
        group, add_flags, del_flags, body = av
        return (group, add_flags, del_flags, _plain(body))
    if op in REPEATS:
        low, high, body = av
        return (low, high, _plain(body))
    if op is C.BRANCH:
        return (None, [_plain(alternative) for alternative in av[1]])
    if op is C.ATOMIC_GROUP:
        return _plain(av)
    if op in (C.ASSERT, C.ASSERT_NOT):
        direction, body = av
        return (direction, _plain(body))
    if op is C.GROUPREF_EXISTS:
        group, yes, no = av
        return (group, _plain(yes), None if no is None else _plain(no))
    if op is C.IN:
        return list(av)
    return av


def children(op, av) -> list[list]:
    """The sub-sequences directly inside one node, in pattern order."""
    if op is C.SUBPATTERN:
        return [av[3]]
    if op in REPEATS:
        return [av[2]]
    if op is C.ATOMIC_GROUP:
        return [av]
    if op is C.BRANCH:
        return list(av[1])
    if op in (C.ASSERT, C.ASSERT_NOT):
        return [av[1]]
    if op is C.GROUPREF_EXISTS:
        return [av[1]] if av[2] is None else [av[1], av[2]]
    return []


def scoped_flags(flags: int, subpattern_av) -> int:
    """Flags inside a group such as (?i:...), which adds and removes flags."""
    _, add_flags, del_flags, _ = subpattern_av
    return (flags | add_flags) & ~del_flags


def with_children(op, av, kids: list[list]):
    """The node (op, av) with its child sequences replaced, in children() order."""
    if op is C.SUBPATTERN:
        return (op, (av[0], av[1], av[2], kids[0]))
    if op in REPEATS:
        return (op, (av[0], av[1], kids[0]))
    if op is C.ATOMIC_GROUP:
        return (op, kids[0])
    if op is C.BRANCH:
        return (op, (None, kids))
    if op in (C.ASSERT, C.ASSERT_NOT):
        return (op, (av[0], kids[0]))
    if op is C.GROUPREF_EXISTS:
        return (op, (av[0], kids[0], kids[1] if len(kids) > 1 else None))
    return (op, av)


# --- which characters a one-character node accepts -------------------------

def accepts(op, av, flags: int, ch: str) -> bool:
    """Whether the one-character node (op, av) matches ch under flags, as sre decides it."""
    return charset_of(op, av, flags).matches(ch)


def charset_of(op, av, flags: int) -> syntax.CharSet:
    """The engine's CharSet for a one-character node; one conversion for both trees."""
    return _charset(op, tuple(av) if op is C.IN else av, flags)


@lru_cache(maxsize=4096)
def _charset(op, av, flags: int) -> syntax.CharSet:
    return syntax._Converter().charset(op, list(av) if op is C.IN else av, flags)


def sample_alphabet(tree: Tree) -> tuple[str, ...]:
    """The engine's sample alphabet for the pattern: two character classes
    overlap exactly when some sample is in both (see alphabet.py)."""
    return alphabet(syntax.parse(tree.source, tree.caller_flags).root)
