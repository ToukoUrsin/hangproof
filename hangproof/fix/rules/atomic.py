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
from ...sre_tree import REPEATS, Tree
from ..tree import Rewrite, contains_op, is_single_character, node_at, repeat_sites, replace_at
from ..writer import write_node


def atomic_rewrites(tree: Tree) -> list[Rewrite]:
    r"""One candidate per greedy repeat whose body can match one text in more
    than one way: (body)* -> (?>body)*.

    This does NOT keep meaning in general: once a round has matched, the
    engine never tries another way to cut that round, and a later part of the
    pattern may need one (^(.*a){3}$ does). It is offered because it defuses
    most exponential cases; only the differential test decides.

    Two places are left alone, because there the difference shows only on
    strings a random sample rarely contains (the differential fuzzer found a
    "verified" rewrite in each):

    * inside a lookaround body, where an atomic group changes what the
      lookaround accepts (the body can no longer give back what the rest of
      the body needs);
    * a body with a lazy repeat in it, where the atomic group commits to the
      lazy, shortest choice, which a later part of the pattern may need to
      extend ((?:\dc??){0,2} then c).
    """
    rewrites = []
    for location in repeat_sites(tree.items, skip=_LOOKAROUNDS):
        op, (low, high, body) = node_at(tree.items, location)
        if not _has_choices(body) or contains_op(body, (C.MIN_REPEAT,)):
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
