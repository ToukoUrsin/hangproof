"""Rule of last resort: wrap the body of an ambiguous repeat in an atomic group.

Unlike the other rules this one does not keep meaning in general, so it is
tried last and its candidates count only if the differential test finds no
disagreement; otherwise they are reported with a counterexample. Because the
test is only a sample, the rule never reaches inside a lookaround (see
atomic_rewrites).
"""
from __future__ import annotations

from re import _constants as C

from ...sre_tree import REPEATS, Tree
from ...model import FixStep
from ..tree import Rewrite, contains_op, is_single_character, node_at, repeat_sites, replace_at
from ..writer import write_node


def atomic_rewrites(tree: Tree) -> list[Rewrite]:
    """One candidate per greedy repeat whose body can match one text in more
    than one way: (body)* -> (?>body)*.

    This does NOT keep meaning in general: once a round has matched, the
    engine never tries another way to cut that round, and a later part of the
    pattern may need one (^(.*a){3}$ does). It is offered because it defuses
    most exponential cases; only the differential test decides.

    Repeats inside a lookaround body are left alone. There an atomic group
    changes what the lookaround accepts (the body can no longer give back
    what the rest of the body needs), and only strings that make the body
    succeed by backtracking show it, which a random sample rarely contains:
    the differential fuzzer found exactly such a "verified" rewrite.
    """
    rewrites = []
    for location in repeat_sites(tree.items, skip=_LOOKAROUNDS):
        op, (low, high, body) = node_at(tree.items, location)
        if not _has_choices(body):
            continue
        atomic = (op, (low, high, [(C.ATOMIC_GROUP, body)]))
        step = FixStep("atomic group", write_node(op, (low, high, body), tree.group_names),
                       write_node(*atomic, tree.group_names))
        rewrites.append(Rewrite(replace_at(tree.items, location, atomic), (step,)))
    return rewrites


_LOOKAROUNDS = (C.ASSERT, C.ASSERT_NOT)


def _has_choices(body) -> bool:
    return not is_single_character(body) and contains_op(body, REPEATS + (C.BRANCH,))
