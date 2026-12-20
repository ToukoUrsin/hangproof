"""Rule: under re.search, start only where a run of the leading repeat begins.

re.search retries the whole pattern at every position, so a leading repeat
that scans a run of n characters fails n times over: n*n steps. A zero-width
guard in front skips the starts inside a run, which can never be the
leftmost match (proved in search_start_rewrite's docstring).
"""
from __future__ import annotations

from re import _constants as C

from ...sre_tree import SINGLE_CHARACTER_OPS, Tree, scoped_flags
from ...model import FixStep
from ..tree import BACKREFERENCES, Rewrite, alternatives_of, contains_op, is_open_repeat, \
    is_single_character
from ..writer import write_node, write_sequence


def search_start_rewrite(tree: Tree, mode: str) -> Rewrite | None:
    r"""Under re.search, put (?<!X) in front of a repeat R = B{m,} that starts
    the pattern, or starts one of its top-level alternatives, where X holds
    the characters that are a whole round of B on their own; in front of
    one character class X (alone or in a group) followed by Y{m,}, put
    (?:(?<!X)|(?!Y)).

    Why this is needed: re.search retries the whole pattern at every
    position, so a leading R that scans a run of n characters and then
    fails fails again from each position inside the run, n*n steps in all
    (trailing \s+$ is the classic case).

    Why meaning is kept: if an alternative matches from i and s[i-1] is in
    X, it also matches from i-1: R takes s[i-1] as one more round and
    everything after R matches as before, from the same position. (For X
    Y{m,}: when s[i-1] is an X and s[i] a Y, X takes s[i-1] and the repeat
    takes s[i] as one more round.) (No
    backreference could see the extra round: patterns with any are left
    alone.) So at the leftmost start, which is what re.search reports, no
    alternative that the guard blocks could have matched; the alternatives
    are tried in the same order with the same outcomes, and the guard is
    zero-width inside any group, so every span is unchanged.

    The run may also start the first round of a repeat that runs at least
    once ((.*a){11}): from i-1 the first round takes s[i-1] as well and the
    rounds after it match as before. And it may follow a multiline ^, which
    holds at i-1 only when i-1 starts a line: the guard then blocks i only
    in that case, (?<!^X) ((?m)^(\s*\w)+$ starting on each of many blank
    lines).
    """
    if mode != "search" or contains_op(tree.items, BACKREFERENCES):
        return None
    steps: list[FixStep] = []
    items = _guard_leading_repeat(tree.items, steps, tree.group_names, tree.flags)
    if not steps:
        return None
    return Rewrite(items, tuple(steps))


# Why a guard keeps meaning, in a report's words (proved in search_start_rewrite).
_GUARD_REASON = ("a match that starts inside the run also starts one character earlier, "
                 "and re.search reports the leftmost")


def _guard_leading_repeat(items, steps: list[FixStep], names: dict, flags: int) -> list:
    """items with a guard before each repeat that can come first in a match,
    looking through leading groups and alternations; each guard adds a step."""
    if not items:
        return items
    (op, av), rest = items[0], items[1:]
    if is_open_repeat(items[0]) or _runs_first(items[0], flags):
        guard = _leading_guard(items, flags)
        if guard is None:
            return items
        # After a multiline ^ the guard is about the run that follows it.
        before = write_sequence(items[:2] if op is C.AT else items[:1], names)
        steps.append(FixStep("search start", before, write_node(*guard, names) + before,
                             _GUARD_REASON))
        return [guard] + items
    single = _single_character(items[0])
    if single is not None and rest and is_open_repeat(rest[0]):
        # X Y{m,}: a match from i also exists from i-1 when s[i-1] is an X
        # and s[i] a Y (X takes s[i-1], the repeat takes s[i] as one more round).
        repeated = rest[0][1][2]
        guard = (C.BRANCH, (None, [[(C.ASSERT_NOT, (-1, [single]))],
                                   [(C.ASSERT_NOT, (1, repeated))]]))
        before = write_sequence(items[:2], names)
        steps.append(FixStep("search start", before, write_node(*guard, names) + before,
                             _GUARD_REASON))
        return [guard] + items
    if op is C.SUBPATTERN:
        group, add_flags, del_flags, body = av
        inner = _guard_leading_repeat(body, steps, names, scoped_flags(flags, av))
        return [(op, (group, add_flags, del_flags, inner))] + rest
    if op is C.BRANCH:
        alternatives = [_guard_leading_repeat(alternative, steps, names, flags)
                        for alternative in av[1]]
        return [(op, (None, alternatives))] + rest
    return items


def _single_character(node):
    """The one-character node that node is, or that a group changing no
    flags holds alone ((.) in (.)/+$); None otherwise."""
    op, av = node
    if op in SINGLE_CHARACTER_OPS:
        return node
    if op is C.SUBPATTERN and not av[1] and not av[2] and is_single_character(av[3]):
        return av[3][0]
    return None


def _runs_first(node, flags: int) -> bool:
    """A repeat that runs at least once, or a multiline ^: what comes first
    in it (or after it) still starts every match."""
    op, av = node
    if op in (C.MAX_REPEAT, C.MIN_REPEAT):
        return av[0] >= 1
    return op is C.AT and av is C.AT_BEGINNING and bool(flags & C.SRE_FLAG_MULTILINE)


def _leading_guard(items, flags: int):
    """(?<!X) for the open repeat that starts every match of items, X
    holding the characters that are a whole round of it on their own,
    looking through groups that change no flags and repeats that run at
    least once; (?<!^X) after a multiline ^. None if there is no such run."""
    if not items:
        return None
    (op, av), rest = items[0], items[1:]
    if is_open_repeat(items[0]):
        rounds = [alternative[0] for alternative in alternatives_of(av[2])
                  if is_single_character(alternative)]
        if rounds:
            return (C.ASSERT_NOT, (-1, [_union(rounds)]))
    if op is C.SUBPATTERN and not av[1] and not av[2]:
        return _leading_guard(av[3], flags)
    if op in (C.MAX_REPEAT, C.MIN_REPEAT) and av[0] >= 1:
        return _leading_guard(av[2], flags)
    if _runs_first(items[0], flags):   # a multiline ^
        after = _leading_guard(rest, flags)
        if after is None:
            return None
        return (C.ASSERT_NOT, (-1, [(op, av)] + after[1][1]))
    return None


def _union(nodes: list):
    """One node matching any character one of the one-character nodes matches."""
    if len(nodes) == 1:
        return nodes[0]
    members = []
    for op, av in nodes:
        if op is C.LITERAL:
            members.append((op, av))
        elif op is C.IN and not any(item_op is C.NEGATE for item_op, _ in av):
            members.extend(av)
        else:
            return (C.BRANCH, (None, [[node] for node in nodes]))
    return (C.IN, members)
