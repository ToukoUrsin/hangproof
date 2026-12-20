"""Rule of last resort: wrap the body of an ambiguous repeat in an atomic group.

Unlike the other rules this one does not keep meaning in general, so it is
tried last, its steps say "tested, not proven", and the verifier asks three
times the usual number of agreeing strings before it counts (verify.py).
Because the test is only a sample, the rule stays away from the places where
a sample is known to miss the difference (see atomic_rewrites).
"""
from __future__ import annotations

from re import _constants as C

from ...model import FixStep
from ...sre_tree import REPEATS, Tree, children, scoped_flags
from ...firstchars import FirstSets
from ..tree import (Rewrite, contains_op, flatten_groups, is_single_character, node_at,
                    repeat_sites, replace_at)
from ..writer import write_node


def atomic_rewrites(tree: Tree) -> list[Rewrite]:
    r"""One candidate per greedy repeat whose body can match one text in more
    than one way: (body)* -> (?>body)*.

    This does NOT keep meaning in general: once a round has matched, the
    engine never tries another way to cut that round, and a later part of the
    pattern may need one (^(.*a){3}$ does). It is offered because it defuses
    most exponential cases; only the differential test decides.

    Three places are left alone, because there the difference shows only on
    strings a random sample rarely contains (the differential fuzzer found a
    "verified" rewrite in each):

    * inside a lookaround body, where an atomic group changes what the
      lookaround accepts (the body can no longer give back what the rest of
      the body needs);
    * a body with a lazy repeat in it, where the atomic group commits to the
      lazy, shortest choice, which a later part of the pattern may need to
      extend ((?:\dc??){0,2} then c);
    * a body that can end with a character what follows the repeat can
      start with ((\w*[ ,]+)* then \w*,): the original may end a round early
      and hand that character on, which the atomic round never gives back.
    """
    sets = FirstSets(tree)
    rewrites = []
    for location in repeat_sites(tree.items, skip=_LOOKAROUNDS):
        op, (low, high, body) = node_at(tree.items, location)
        if not _has_choices(body) or contains_op(body, (C.MIN_REPEAT,)):
            continue
        if _hands_on_to_what_follows(sets, tree, location, body):
            continue
        atomic = (op, (low, high, [(C.ATOMIC_GROUP, body)]))
        step = FixStep("atomic group", write_node(op, (low, high, body), tree.group_names),
                       write_node(*atomic, tree.group_names), _UNPROVEN, exact=False)
        rewrites.append(Rewrite(replace_at(tree.items, location, atomic), (step,)))
    return rewrites


_LOOKAROUNDS = (C.ASSERT, C.ASSERT_NOT)
_UNPROVEN = ("tested, not proven: it keeps meaning only if no later part of the pattern "
             "needs another way to match a round")


def _has_choices(body) -> bool:
    return not is_single_character(body) and contains_op(body, REPEATS + (C.BRANCH,))


def _hands_on_to_what_follows(sets: FirstSets, tree: Tree, location: tuple, body) -> bool:
    """Whether a round of body can end with a character that what follows
    the repeat can start with. Where either set is not known (an anchor or a
    lookaround decides), the rewrite is left to the differential test."""
    flags = _flags_at(tree.items, location, tree.flags)
    last, _ = sets.sequence(body, flags, backwards=True)
    follow = _follow_at(sets, tree.items, location, tree.flags, after=frozenset(), ends=True)
    return last is not None and follow is not None and bool(last & follow)


def _follow_at(sets: FirstSets, items, location: tuple, flags: int, after: frozenset | None,
               ends: bool) -> frozenset | None:
    """The first set of what follows the node at location, None if unknown.

    after is the first set of what follows items; ends says that nothing but
    a final $ follows them. A final $ (without MULTILINE) asks for nothing:
    it matches before the end only at a last newline, and a round that
    consumed that newline reached the end of the input, where $ already
    matched on the atomic round's own path.
    """
    index = location[0]
    rest = items[index + 1:]
    ends = ends and _only_a_final_dollar(rest)
    follow = frozenset() if ends else sets.follow(rest, flags, after)
    if len(location) == 1:
        return follow
    op, av = items[index]
    if op in REPEATS:
        # Inside a repeat, a round is followed by another round or by what follows the repeat.
        body_first, _ = sets.sequence(av[2], flags)
        follow = None if body_first is None or follow is None else body_first | follow
        ends = False
    inner_flags = scoped_flags(flags, av) if op is C.SUBPATTERN else flags
    return _follow_at(sets, children(op, av)[location[1]], location[2:], inner_flags, follow, ends)


def _only_a_final_dollar(rest) -> bool:
    """rest is empty or a lone $ (groups opened up)."""
    nodes = flatten_groups(rest)
    return not nodes or (len(nodes) == 1 and nodes[0][0] is C.AT and nodes[0][1] is C.AT_END)


def _flags_at(items, location: tuple, flags: int) -> int:
    """The flags in force at location: the pattern's, changed by every group on the way."""
    op, av = items[location[0]]
    if len(location) == 1:
        return flags
    inner_flags = scoped_flags(flags, av) if op is C.SUBPATTERN else flags
    return _flags_at(children(op, av)[location[1]], location[2:], inner_flags)
