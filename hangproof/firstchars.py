"""Which characters a part of a pattern needs where it starts.

Shared by the fixer's rules and by the measured sweep, which starts its
attacks with characters a match can start with.
Two rules (possessive repeats, folding optionals between stars) are exact only
when one part of the pattern cannot start with a character another part
consumed. This module answers that question over the engine's sample
alphabet for the pattern (sre_tree.sample_alphabet), in which two classes
overlap exactly when some sample is in both, with the engine's own character
tests; the differential test then checks the rewrite on real strings.
"""
from __future__ import annotations

from re import _constants as C

from .sre_tree import REPEATS, SINGLE_CHARACTER_OPS, Tree, accepts, sample_alphabet, scoped_flags


class FirstSets:
    """The characters each part of a pattern needs at the position it starts.

    For a part P and a position p before the end of the input, the set holds
    every character s[p] can be for P to match at p. None means P's success
    there depends on more than s[p]. Sets are taken over the engine's sample
    alphabet for the pattern (sre_tree.sample_alphabet).
    """

    def __init__(self, tree: Tree):
        self._alphabet = sample_alphabet(tree)
        self._chars: dict = {}

    def chars(self, op, av, flags: int) -> frozenset:
        key = (op, tuple(av) if op is C.IN else av, flags)
        if key not in self._chars:
            self._chars[key] = frozenset(ch for ch in self._alphabet if accepts(op, av, flags, ch))
        return self._chars[key]

    def sequence(self, items, flags: int,
                 backwards: bool = False) -> tuple[frozenset | None, bool]:
        """(first set, whether the sequence can match the empty string).

        Read backwards, the set is of the characters a match can end with.
        """
        first: set[str] = set()
        for op, av in reversed(items) if backwards else items:
            node_first, nullable = self.node(op, av, flags, backwards)
            if node_first is None:
                return None, False
            first |= node_first
            if not nullable:
                return frozenset(first), False
        return frozenset(first), True

    def node(self, op, av, flags: int,
             backwards: bool = False) -> tuple[frozenset | None, bool]:
        if op in SINGLE_CHARACTER_OPS:
            return self.chars(op, av, flags), False
        if op is C.SUBPATTERN:
            return self.sequence(av[3], scoped_flags(flags, av), backwards)
        if op is C.ATOMIC_GROUP:
            return self.sequence(av, flags, backwards)
        if op in REPEATS:
            first, nullable = self.sequence(av[2], flags, backwards)
            return first, nullable or av[0] == 0
        if op is C.BRANCH:
            return self._branch(av[1], flags, backwards)
        if backwards:
            return None, False   # what an anchor asks of the character before it is not modelled
        if op is C.AT and av is C.AT_END:
            # Before the end, $ matches only in front of a newline (with or
            # without MULTILINE), so whatever follows it needs s[p] == '\n' too.
            return frozenset("\n"), False
        if op is C.AT and av is C.AT_END_STRING:
            return frozenset(), False   # \Z never matches before the end
        return None, False

    def _branch(self, alternatives, flags: int,
                backwards: bool) -> tuple[frozenset | None, bool]:
        first: set[str] = set()
        nullable = False
        for alternative in alternatives:
            alternative_first, alternative_nullable = self.sequence(alternative, flags, backwards)
            if alternative_first is None:
                return None, False
            first |= alternative_first
            nullable = nullable or alternative_nullable
        return frozenset(first), nullable

    def follow(self, items, flags: int, after: frozenset | None) -> frozenset | None:
        """First set of items followed by a continuation whose first set is after."""
        first, nullable = self.sequence(items, flags)
        if first is None or not nullable:
            return first
        return None if after is None else first | after
