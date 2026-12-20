"""Rule of last resort: wrap the body of an ambiguous repeat in an atomic group.

Unlike the other rules this one does not keep meaning in general, so it is
tried last, its steps say "tested, not proven", and the verifier asks three
times the usual number of agreeing strings before it counts (verify.py).
Because the test is only a sample, the rule stays away from the places where
a sample is known to miss the difference (see atomic_rewrites). One shape,
a run of one class beside one part of another class with nothing after the
loop that can start with either, is proven (_one_way_to_go_on) and says so.
"""
from __future__ import annotations

from re import _constants as C

from ...model import FixStep
from ...sre_tree import REPEATS, SINGLE_CHARACTER_OPS, Tree, children, scoped_flags
from ...firstchars import FirstSets
from ..tree import (BACKREFERENCES, Rewrite, contains_op, flatten_groups, is_single_character,
                    node_at, repeat_sites, replace_at)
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
        if len(body) == 1 and body[0][0] is C.ATOMIC_GROUP:
            continue   # already atomic
        if _hands_on_to_what_follows(sets, tree, location, body):
            continue
        atomic = (op, (low, high, [(C.ATOMIC_GROUP, body)]))
        proven = high == C.MAXREPEAT and _one_way_to_go_on(sets, tree, location, body)
        step = FixStep("atomic group", write_node(op, (low, high, body), tree.group_names),
                       write_node(*atomic, tree.group_names), _PROVEN if proven else _UNPROVEN,
                       exact=proven)
        rewrites.append(Rewrite(replace_at(tree.items, location, atomic), (step,)))
    return rewrites


_LOOKAROUNDS = (C.ASSERT, C.ASSERT_NOT)
_UNPROVEN = ("tested, not proven: it keeps meaning only if no later part of the pattern "
             "needs another way to match a round")
_PROVEN = ("a round can only end inside its runs, where neither another round nor what "
           "follows can start")


def _has_choices(body) -> bool:
    return not is_single_character(body) and contains_op(body, REPEATS + (C.BRANCH,))


def _one_way_to_go_on(sets: FirstSets, tree: Tree, location: tuple, body) -> bool:
    r"""Whether (?>B)* provably keeps the meaning of (B)*, for the loop at
    location (greedy, no upper bound): B is a run C{a,} of one class C
    (a >= 1, greedy, unbounded) and, before or after it, one part T that is
    one character class S or a greedy or possessive repeat of one, with S and C disjoint,
    and no character of C or S can start what follows the loop (a final $
    excepted, see _follow_at). (\w+\s?)* and (\s*\w+)* are the classic cases.

    Proof. The atomic group keeps the first end e1 of a round and drops its
    other ends. Both forms try everything that goes on from e1 first, in the
    same way, so it is enough that a successful way on from any other end e2
    passes through the state the loop is in at e1: then the first match, and
    every group, is the same (patterns with backreferences, which could see
    the groups held on the way, are left alone).
    A round's ends: with T after the run, the round ends inside C's run
    (where T, facing a character of C, matches nothing) or at the end r of
    the run followed by one of T's ends; greedy tries r and T's longest end
    first, so that is e1, and T's other ends come before it. With T before
    the run, T must take everything up to where C's run starts, so the round
    ends inside C's run, e1 being the run's end.
    From an end e2 inside C's run the next character is a C: nothing after
    the loop can start with it, so only further rounds go on, and to get
    past r one of them must end where a round ending at r ends: at e1, or at
    one of T's other ends. From one of T's other ends the next character is
    an S: no round can start with it (rounds start with C, or with T, which
    a round after C's run cannot reach) and nothing after the loop can
    either. So every successful way on passes through the loop at e1, with
    more rounds behind it, which a loop without an upper bound allows.
    """
    if contains_op(tree.items, BACKREFERENCES):
        return False
    items = body
    if len(body) == 1 and body[0][0] is C.SUBPATTERN and not body[0][1][1] and not body[0][1][2]:
        items = body[0][1][3]
    if len(items) != 2:
        return False
    flags = _flags_at(tree.items, location, tree.flags)
    if _is_run(items[0]):
        run, part = items
    elif _is_run(items[1]):
        part, run = items
    else:
        return False
    part_class = _single_class_of(part)
    if part_class is None:
        return False
    run_chars = sets.chars(*run[1][2][0], flags)
    part_chars = sets.chars(*part_class, flags)
    follow = _follow_at(sets, tree.items, location, tree.flags, after=frozenset(), ends=True)
    return (not run_chars & part_chars and follow is not None
            and not follow & (run_chars | part_chars))


def _is_run(node) -> bool:
    """C{a,} for one character class C, a >= 1, greedy."""
    op, av = node
    return op is C.MAX_REPEAT and av[0] >= 1 and av[1] == C.MAXREPEAT and is_single_character(av[2])


def _single_class_of(node):
    """The class of a one-character node, or of a greedy or possessive
    repeat of one (a possessive part only has fewer ends); else None."""
    op, av = node
    if op in SINGLE_CHARACTER_OPS:
        return node
    if op in (C.MAX_REPEAT, C.POSSESSIVE_REPEAT) and is_single_character(av[2]):
        return av[2][0]
    return None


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
