r"""Rules for alternations: alternatives that several rounds of a loop
already cover, and single-character alternatives that one class can stand for.

Both remove ways of matching the same text twice, which is what makes a loop
over an alternation exponential ((a|b|ab)*, (.|\s)*). Each method of
_Simplifier gives its proof of exactness; the verifier then checks every
rewrite on real strings anyway.
"""
from __future__ import annotations

from re import _constants as C

from ...firstchars import FirstSets
from ...model import FixStep
from ...sre_tree import SINGLE_CHARACTER_OPS, Tree, children, scoped_flags, with_children
from ..tree import BACKREFERENCES, Rewrite, contains_op, is_single_character
from ..writer import write_node, write_sequence

# A loop body is only spelled out as its list of fixed strings up to this
# many; longer lists come from bodies no person writes as an alternation.
MAX_ALTERNATIVES = 32
# Any character, written as one class: \s and \S between them hold every character.
ANY_CHARACTER = (C.IN, [(C.CATEGORY, C.CATEGORY_SPACE), (C.CATEGORY, C.CATEGORY_NOT_SPACE)])


def alternation_rewrite(tree: Tree) -> Rewrite | None:
    """Drop the alternatives of an unbounded loop that rounds of earlier
    alternatives already match, and merge adjacent single-character
    alternatives into one class; None when neither applies."""
    simplifier = _Simplifier(tree)
    items = simplifier.sequence(tree.items, tree.flags)
    if not simplifier.steps:
        return None
    return Rewrite(items, tuple(simplifier.steps))


class _Simplifier:
    """Rebuilds a tree bottom-up, simplifying alternations."""

    def __init__(self, tree: Tree):
        self._sets = FirstSets(tree)
        self._names = tree.group_names
        # Dropping an alternative changes what a group around the loop held
        # on the way to a failure; only a backreference could observe that.
        self._has_backreferences = contains_op(tree.items, BACKREFERENCES)
        self.steps: list[FixStep] = []

    def sequence(self, items, flags: int) -> list:
        return [self._node(op, av, flags) for op, av in items]

    def _node(self, op, av, flags: int):
        unbounded = op in (C.MAX_REPEAT, C.MIN_REPEAT) and av[1] == C.MAXREPEAT
        if unbounded and not self._has_backreferences:
            # Before the body's own alternations are merged: a merged class
            # can hide that an alternative is a run of others (a|aa|ab).
            low, high, body = av
            av = (low, high, self._without_covered(body, flags))
        inner_flags = scoped_flags(flags, av) if op is C.SUBPATTERN else flags
        op, av = with_children(op, av, [self.sequence(child, inner_flags)
                                         for child in children(op, av)])
        if op is C.BRANCH:
            return self._merged(av[1], flags)
        return (op, av)

    def _without_covered(self, body, flags: int) -> list:
        r"""The body of an unbounded loop without the alternatives that
        rounds of other alternatives already match, an earlier one first:
        (a|b|ab)* -> (a|b)*, and (?:a|aa|ab)* -> (?:a|ab)*.

        The body is read as its fixed strings of character classes in the
        order the matcher tries them (re's parser writes a|aa|ab as
        a(?:|a|b); the order is the same). An alternative X is dropped when
        it is a run of alternatives Y1 Y2 ... Yk, each class of X inside the
        class of Y at the same place, and Y1 comes before X.

        Exact. Wherever X matches at position i, Y1 is tried there first,
        and the loop then goes on from i + |Y1|: whatever it does there
        includes taking Y2 ... Yk as the next rounds, which matches the same
        text as X and leaves the loop in the same place, with no fewer ways
        to go on (one or more rounds more than after X only helps a lower
        bound; there is no upper bound). So every match through X is
        preceded, in the order the matcher tries, by a match through Y1 ...
        Yk: if the matcher ever reached X, everything that could follow it
        had already failed. The first match, its span and every group are
        therefore the same; a group around the body ends at the same text
        too, since X is never part of the match that is returned.
        (Backreferences could see the groups held on the way, so patterns
        with any are left alone.)
        """
        group, inner = _unwrapped(body)
        strings = self._fixed_strings(inner)
        # An empty round ends re's loop, which the proof does not cover.
        if strings is None or len(strings) < 2 or not all(strings):
            return body
        kept = list(strings)
        index = 1
        while index < len(kept):
            pieces = self._pieces_of(kept, index, flags)
            if pieces is None:
                index += 1
                continue
            dropped = kept.pop(index)
            self.steps.append(FixStep(
                "covered alternative", write_sequence(dropped, self._names), "(dropped)",
                f"{' then '.join(write_sequence(piece, self._names) for piece in pieces)} "
                f"in later rounds match the same text first"))
        if len(kept) == len(strings):
            return body
        rebuilt = kept[0] if len(kept) == 1 else [self._merged(kept, flags)]
        return rebuilt if group is _NO_GROUP else [(C.SUBPATTERN, (group, 0, 0, rebuilt))]

    def _fixed_strings(self, items) -> list | None:
        """items as the fixed strings of one-character nodes they can match,
        in the order the matcher tries them; None if items are not that, or
        are too many."""
        strings: list = [[]]
        for op, av in items:
            if op in SINGLE_CHARACTER_OPS:
                options = [[(op, av)]]
            elif op is C.BRANCH:
                options = []
                for alternative in av[1]:
                    spelled = self._fixed_strings(alternative)
                    if spelled is None:
                        return None
                    options += spelled
            elif op is C.SUBPATTERN and av[:3] == (None, 0, 0):
                options = self._fixed_strings(av[3])
                if options is None:
                    return None
            else:
                return None
            strings = [string + option for string in strings for option in options]
            if len(strings) > MAX_ALTERNATIVES:
                return None
        return strings

    def _pieces_of(self, strings: list, index: int, flags: int) -> list | None:
        """Alternatives Y1 ... Yk whose run matches every text strings[index]
        does, Y1 coming before it; None if there are none."""
        target = strings[index]
        others = strings[:index] + strings[index + 1:]
        # Breadth-first over offsets into target: the pieces that reach each one.
        reached = {}
        for earlier in strings[:index]:
            if self._fits(earlier, target, 0, flags):
                reached.setdefault(len(earlier), [earlier])
        frontier = sorted(reached)
        while frontier:
            offset = frontier.pop(0)
            if offset == len(target):
                return reached[offset]
            for piece in others:
                end = offset + len(piece)
                if end not in reached and self._fits(piece, target, offset, flags):
                    reached[end] = reached[offset] + [piece]
                    frontier.append(end)
        return None

    def _fits(self, piece: list, target: list, offset: int, flags: int) -> bool:
        """Whether piece matches every text that target[offset:offset + len(piece)] matches."""
        if offset + len(piece) > len(target):
            return False
        return all(self._sets.chars(*narrow, flags) <= self._sets.chars(*wide, flags)
                   for narrow, wide in zip(target[offset:], piece))

    def _merged(self, alternatives: list, flags: int):
        r"""The alternation with each run of adjacent single-character
        alternatives merged into one class: (.|\s) -> [\s\S], (a|b|cd) ->
        (?:[ab]|cd). The node that replaces the alternation.

        Exact: every alternative of a run consumes exactly the one character
        at the current position, so each leads to the same continuation from
        the same position. When the first of them that accepts the character
        is followed by a failure, every later one that accepts it fails the
        same way; the class tries that continuation once, with the same
        outcome. A group around the alternation holds the same one character
        either way, and the run keeps its place among the other alternatives,
        so the order of everything else is unchanged.
        """
        rebuilt: list = []
        run: list = []
        for alternative in [*alternatives, None]:
            if alternative is not None and is_single_character(alternative):
                run.append(alternative[0])
                continue
            union = self._union(run, flags) if len(run) > 1 else None
            if union is None:
                rebuilt += [[node] for node in run]
            else:
                self.steps.append(FixStep(
                    "single-character alternatives",
                    "|".join(write_node(*node, self._names) for node in run),
                    write_node(*union, self._names),
                    "each consumes the same one character, so one class tries it once"))
                rebuilt.append([union])
            run = []
            if alternative is not None:
                rebuilt.append(alternative)
        if len(rebuilt) == 1 and len(rebuilt[0]) == 1:
            return rebuilt[0][0]
        return (C.BRANCH, (None, rebuilt))

    def _union(self, nodes: list, flags: int):
        """One node matching exactly the characters some node of nodes
        matches, or None when no single node can be written for it."""
        sets = [self._sets.chars(*node, flags) for node in nodes]
        everything = frozenset().union(*sets)
        for node, chars in zip(nodes, sets):
            if chars == everything:
                return node
        members = []
        for op, av in nodes:
            if op is C.LITERAL:
                members.append((op, av))
            elif op is C.IN and not any(item_op is C.NEGATE for item_op, _ in av):
                members.extend(av)
            else:
                break
        else:
            return (C.IN, members)
        # . (without DOTALL) misses only the newline, so with a node that
        # matches a newline the union is every character.
        if any(op is C.ANY for op, _ in nodes) and "\n" in everything:
            return ANY_CHARACTER
        return None


_NO_GROUP = object()


def _unwrapped(body) -> tuple:
    """(group, items) for a body that is one group changing no flags, else
    (_NO_GROUP, body): the alternatives live inside such a group."""
    if len(body) == 1 and body[0][0] is C.SUBPATTERN and not body[0][1][1] and not body[0][1][2]:
        return body[0][1][0], body[0][1][3]
    return _NO_GROUP, body
