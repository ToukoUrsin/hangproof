"""Rule of last resort: wrap the body of an ambiguous repeat in an atomic group.

Unlike the other rules this one does not keep meaning in general, so it is
tried last and its candidates count only if the differential test finds no
disagreement; otherwise they are reported with a counterexample.
"""
from __future__ import annotations

from re import _constants as C

from ...generate import REPEATS, Tree
from ..tree import Rewrite, contains_op, is_single_character, node_at, repeat_sites, replace_at
from ..writer import write_node


def atomic_rewrites(tree: Tree) -> list[Rewrite]:
    """One candidate per greedy repeat whose body can match one text in more
    than one way: (body)* -> (?>body)*.

    This does NOT keep meaning in general: once a round has matched, the
    engine never tries another way to cut that round, and a later part of the
    pattern may need one (^(.*a){3}$ does). It is offered because it defuses
    most exponential cases; only the differential test decides.
    """
    rewrites = []
    for location in repeat_sites(tree.items):
        op, (low, high, body) = node_at(tree.items, location)
        if not _has_choices(body):
            continue
        atomic = (op, (low, high, [(C.ATOMIC_GROUP, body)]))
        how = (f"atomic group: {write_node(op, (low, high, body), tree.group_names)} -> "
               f"{write_node(*atomic, tree.group_names)}")
        rewrites.append(Rewrite(replace_at(tree.items, location, atomic), how))
    return rewrites


def _has_choices(body) -> bool:
    return not is_single_character(body) and contains_op(body, REPEATS + (C.BRANCH,))
