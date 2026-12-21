"""Rule: a lazy scan stops at the first delimiter, when the rest of the
pattern cannot succeed after a later one without succeeding after the first.

A lazy repeat followed by one character D tries every later D and rescans
the rest from each; when the rest is monotone in where it starts (proved in
first_delimiter_rewrite's docstring), only the first D matters, and a
possessive scan to it is linear.
"""
from __future__ import annotations

from re import _constants as C

from ...sre_tree import SINGLE_CHARACTER_OPS, Tree
from ...model import FixStep
from ...firstchars import FirstSets
from ..tree import BACKREFERENCES, Rewrite, contains_op, flatten_groups, is_single_character
from ..writer import write_node, write_sequence


def first_delimiter_rewrite(tree: Tree, mode: str, possessive: bool = True) -> Rewrite | None:
    """B{m,}?D -> B{m}(?:B but not D)*+D: a lazy repeat of one class B,
    followed by a one-character D, stops at the first D past its minimum,
    when the rest T of the pattern after D cannot succeed after a later D
    without succeeding after the first.

    Why this is needed: the lazy repeat tries every later D in turn and
    rescans T from each, n*n steps when T fails.

    Proof: the lazy repeat can stop only in front of a D; it tries those
    places in order, p1 < p2 < ..., and the rewrite reaches p1 the same way
    and tries nothing else. T has the property in two cases. (a) T is empty
    under match or search, where the match may end anywhere: T always
    succeeds after p1. (b) T starts with a repeat X{k,} (not possessive)
    whose class X takes every character B and D can match: a match of T
    after a later p becomes a match after p1, X taking the characters in
    between (each of them a B or a D) as extra rounds, everything after X
    unchanged. So if T fails after p1 the original fails too, and if it
    succeeds both return that same match. Patterns with backreferences are
    left alone, since T could then see the different group texts.

    possessive=False writes the scan greedy, (?:B but not D)*, for Pythons
    before 3.11: the scan's class leaves D out, so whatever it gives back is
    never a D, and D, which must come next, fails there at once. Greedy and
    possessive then reach the same D the same way; the greedy one only takes
    a step per character it gives back.
    """
    writer = _DelimiterWriter(tree, mode, possessive)
    items = writer.sequence(tree.items, tree.flags, [])
    if not writer.steps:
        return None
    return Rewrite(items, tuple(writer.steps))


class _DelimiterWriter:
    """Rebuilds a tree, ending eligible lazy scans at their first delimiter."""

    def __init__(self, tree: Tree, mode: str, possessive: bool):
        self._possessive = possessive
        self._sets = FirstSets(tree)
        self._names = tree.group_names
        self._mode = mode
        self._has_backreferences = contains_op(tree.items, BACKREFERENCES)
        self.steps: list[FixStep] = []

    def sequence(self, items, flags: int, continuation: list) -> list:
        """items rebuilt; continuation is everything after them to the end of the pattern."""
        rebuilt = []
        for index, (op, av) in enumerate(items):
            rebuilt.extend(self._node(op, av, flags, items[index + 1:] + continuation))
        return rebuilt

    def _node(self, op, av, flags: int, to_end: list) -> list:
        if op is C.MIN_REPEAT and self._stops_at_first_delimiter(av, flags, to_end):
            return self._scan_to_first(op, av, flags, flatten_groups(to_end)[0])
        if op is C.SUBPATTERN and not av[1] and not av[2]:
            group, _, _, body = av
            return [(op, (group, 0, 0, self.sequence(body, flags, to_end)))]
        if op is C.BRANCH:
            return [(op, (None, [self.sequence(alt, flags, to_end) for alt in av[1]]))]
        return [(op, av)]

    def _stops_at_first_delimiter(self, av, flags: int, to_end: list) -> bool:
        low, high, body = av
        if self._has_backreferences or high != C.MAXREPEAT or not is_single_character(body):
            return False
        rest = flatten_groups(to_end)
        if not rest or rest[0][0] not in SINGLE_CHARACTER_OPS:
            return False
        delimiter, tail = rest[0], rest[1:]
        if not tail:
            return self._mode != "fullmatch"
        op, star = tail[0]
        if op not in (C.MAX_REPEAT, C.MIN_REPEAT) or star[1] != C.MAXREPEAT \
                or not is_single_character(star[2]):
            return False
        scanned = self._sets.chars(*body[0], flags) | self._sets.chars(*delimiter, flags)
        return scanned <= self._sets.chars(*star[2][0], flags)

    def _scan_to_first(self, op, av, flags: int, delimiter) -> list:
        low, _, body = av
        minimum = [] if low == 0 else body if low == 1 else [(C.MAX_REPEAT, (low, low, body))]
        scan_op = C.POSSESSIVE_REPEAT if self._possessive else C.MAX_REPEAT
        scan = [(scan_op, (0, C.MAXREPEAT, _without(body[0], delimiter, flags)))]
        stop = write_node(*delimiter, self._names)
        self.steps.append(FixStep("first delimiter", write_node(op, av, self._names),
                                  write_sequence(minimum + scan, self._names),
                                  f"what follows cannot match after a later {stop} "
                                  f"unless it matches after the first"))
        return minimum + scan


def _without(node, delimiter, flags: int) -> list:
    """A body matching what the one-character node matches, except the delimiter.

    A negated class when both are that simple, else (?!D)X, which is exact
    for any one-character D and X.
    """
    op, av = node
    if delimiter[0] is C.LITERAL:
        excluded = (C.LITERAL, delimiter[1])
        if op is C.ANY:
            newline = [] if flags & C.SRE_FLAG_DOTALL else [(C.LITERAL, ord("\n"))]
            return [(C.IN, [(C.NEGATE, None), excluded] + newline)]
        if op is C.NOT_LITERAL:
            return [(C.IN, [(C.NEGATE, None), (C.LITERAL, av), excluded])]
        if op is C.IN and any(item_op is C.NEGATE for item_op, _ in av):
            return [(C.IN, list(av) + [excluded])]
    return [(C.ASSERT_NOT, (1, [delimiter])), node]
