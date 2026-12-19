"""safe-regex's heuristic, reimplemented on CPython's own parse tree.

The published rule (safe-regex 2.1.1, lib/heuristic-analyzer.js,
https://unpkg.com/safe-regex@2.1.1/lib/heuristic-analyzer.js): a regex is vulnerable when its
star height, the deepest nesting of repetition nodes, exceeds 1, or when it holds more than 25
repetition nodes. Every quantifier is a repetition node there (?, *, +, {m,n}), so it is here.
The rule offers no attack string, so this baseline never has a witness to measure.
"""
from __future__ import annotations

import re
import time
from re import _constants as sre
from re import _parser

from bench.verdict import ABSTAIN, CLEAR, FLAGGED, ToolVerdict

STAR_HEIGHT_LIMIT = 1
REPETITION_LIMIT = 25
_REPEATS = (sre.MAX_REPEAT, sre.MIN_REPEAT, sre.POSSESSIVE_REPEAT)


def _children(value):
    """Sub-patterns nested anywhere in an opcode's argument (groups, branches, lookarounds)."""
    if isinstance(value, _parser.SubPattern):
        yield value
    elif isinstance(value, (tuple, list)):
        for item in value:
            yield from _children(item)


def repetition_profile(tree, depth: int = 0) -> tuple[int, int]:
    """(star height, number of repetition nodes) of a parsed pattern."""
    height, count = depth, 0
    for op, argument in tree:
        inner = depth + 1 if op in _REPEATS else depth
        count += op in _REPEATS
        height = max(height, inner)
        for child in _children(argument):
            child_height, child_count = repetition_profile(child, inner)
            height = max(height, child_height)
            count += child_count
    return height, count


def analyse(pattern: str, flags: int) -> ToolVerdict:
    start = time.perf_counter()
    try:
        height, count = repetition_profile(_parser.parse(pattern, flags))
    except (re.error, RecursionError) as error:
        return ToolVerdict(ABSTAIN, seconds=time.perf_counter() - start, detail=str(error))
    vulnerable = height > STAR_HEIGHT_LIMIT or count > REPETITION_LIMIT
    return ToolVerdict(FLAGGED if vulnerable else CLEAR, seconds=time.perf_counter() - start,
                       detail=f"star height {height}, {count} repetitions")
