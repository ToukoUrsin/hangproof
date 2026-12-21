"""Plain-list parse trees: the shapes the rewrite rules look for, and the
surgery they do.

Trees come from sre_tree.parse_tree: nested lists of (opcode, argument) pairs
taken from CPython's own parser, so a rule sees exactly what the matcher runs.
Rules never mutate a tree; every helper here returns a rebuilt copy.
"""
from __future__ import annotations

from dataclasses import dataclass
from re import _constants as C

from ..model import FixStep
from ..sre_tree import SINGLE_CHARACTER_OPS, children, with_children


@dataclass(frozen=True)
class Rewrite:
    """A changed parse tree and the steps that changed it."""

    items: list
    steps: tuple[FixStep, ...]

    @property
    def how(self) -> str:
        """The steps in words, one after another."""
        return "; ".join(describe_step(step) for step in self.steps)


def describe_step(step: FixStep) -> str:
    """'rule: before -> after (reason)', the step as a report line."""
    text = f"{step.rule}: {step.before} -> {step.after}"
    return f"{text} ({step.reason})" if step.reason else text


BACKREFERENCES = (C.GROUPREF, C.GROUPREF_EXISTS)


def alternatives_of(items) -> list:
    """items as a list of alternatives, looking through nested alternations
    and through groups that change no flags (a group's boundaries do not
    change which texts it matches)."""
    if len(items) == 1:
        op, av = items[0]
        if op is C.BRANCH:
            return [nested for alternative in av[1] for nested in alternatives_of(alternative)]
        if op is C.SUBPATTERN and not av[1] and not av[2]:
            return alternatives_of(av[3])
    return [items]


def flatten_groups(items) -> list:
    """items with every group that changes no flags opened up into its items."""
    linear = []
    for op, av in items:
        if op is C.SUBPATTERN and not av[1] and not av[2]:
            linear.extend(flatten_groups(av[3]))
        else:
            linear.append((op, av))
    return linear


# Syntax that re accepts only from Python 3.11 on.
NEW_SYNTAX = (C.POSSESSIVE_REPEAT, C.ATOMIC_GROUP)
NEW_SYNTAX_PYTHON = (3, 11)


def needs_python(items) -> str:
    """"3.11" when items use possessive quantifiers or atomic groups, which
    re accepts only from Python 3.11 on; "" when they use neither."""
    return ".".join(map(str, NEW_SYNTAX_PYTHON)) if contains_op(items, NEW_SYNTAX) else ""


def referenced_groups(items) -> set:
    """The group numbers a backreference or a conditional in items refers to."""
    found = set()
    for op, av in items:
        if op is C.GROUPREF:
            found.add(av)
        elif op is C.GROUPREF_EXISTS:
            found.add(av[0])
        for child in children(op, av):
            found |= referenced_groups(child)
    return found


def groups_in(items) -> set:
    """The numbers of the capturing groups in items."""
    found = set()
    for op, av in items:
        if op is C.SUBPATTERN and av[0] is not None:
            found.add(av[0])
        for child in children(op, av):
            found |= groups_in(child)
    return found


def is_single_character(items) -> bool:
    return len(items) == 1 and items[0][0] in SINGLE_CHARACTER_OPS


def is_fixed_string(items) -> bool:
    """A non-empty sequence of one-character nodes: it matches only texts of its own length."""
    return bool(items) and all(op in SINGLE_CHARACTER_OPS for op, _ in items)


def repeat_counts(node) -> tuple | None:
    """(low, high, body) of a greedy repeat of one character class, with a
    lone one-character node read as X{1,1}; None for anything else."""
    op, av = node
    if op in SINGLE_CHARACTER_OPS:
        return (1, 1, [node])
    if op is C.MAX_REPEAT and is_single_character(av[2]):
        return av
    return None


def is_open_repeat(node) -> bool:
    """B{m,} or B{m,}? for any body B: a repeat that tries every count."""
    op, av = node
    return op in (C.MAX_REPEAT, C.MIN_REPEAT) and av[1] == C.MAXREPEAT


def is_open_star(node) -> bool:
    """X* (greedy) for one character class X."""
    op, av = node
    return op is C.MAX_REPEAT and av[0] == 0 and av[1] == C.MAXREPEAT and is_single_character(av[2])


def is_open_single_repeat(node) -> bool:
    """X* or X+ (greedy, unbounded) for one character class X."""
    op, av = node
    if op is not C.MAX_REPEAT:
        return False
    low, high, body = av
    return low <= 1 and high == C.MAXREPEAT and is_single_character(body)


def contains_op(items, ops) -> bool:
    for op, av in items:
        if op in ops or any(contains_op(child, ops) for child in children(op, av)):
            return True
    return False


def repeat_sites(items, location: tuple = (), skip: tuple = ()):
    """Locations of every greedy repeat, outermost first, not looking inside
    nodes whose opcode is in skip.

    A location alternates node indexes and child slots: (2, 0, 1) is node 1
    of the first child sequence of node 2.
    """
    for index, (op, av) in enumerate(items):
        here = location + (index,)
        if op is C.MAX_REPEAT:
            yield here
        if op in skip:
            continue
        for slot, child in enumerate(children(op, av)):
            yield from repeat_sites(child, here + (slot,), skip)


def node_at(items, location: tuple):
    node = items[location[0]]
    for slot, index in zip(location[1::2], location[2::2]):
        node = children(*node)[slot][index]
    return node


def replace_at(items, location: tuple, new_node) -> list:
    index = location[0]
    if len(location) == 1:
        replacement = new_node
    else:
        op, av = items[index]
        kids = children(op, av)
        slot = location[1]
        kids[slot] = replace_at(kids[slot], location[2:], new_node)
        replacement = with_children(op, av, kids)
    return items[:index] + [replacement] + items[index + 1:]
