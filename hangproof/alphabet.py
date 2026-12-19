"""A finite alphabet that stands for every character the pattern can tell apart.

The pair and triple products intersect character predicates at every step;
doing that on sets of code points would be slow and doing it on a hand-picked
alphabet would miss overlaps. The decision: sample the alphabet from the
pattern itself (every literal and range end, its neighbours and case
variants) plus one character of each kind a category can hold, so two
predicates overlap exactly when some sample satisfies both.
"""
from __future__ import annotations

from . import syntax
from .syntax import Alt, Atomic, Char, CharSet, Conditional, Group, Look, Repeat, Seq

# One sample of each kind of character a category or a negated class can
# contain, so that two predicates that overlap only away from the pattern's
# own literals still share a sample.
_COMMON_SAMPLES = ("a0A_!-.@/ \t\n\r\x0b\x0c\x1c\x85\xa0\u2028\u3000\xe9\xdf\u017f\u212a"
                   "\u0130\u0131\xb2\u0663\u2160\u03a9\x00\x7f\uffff\U0001f600")
_WITNESS_SCAN = 64


def alphabet(root) -> tuple[str, ...]:
    r"""The sample characters for the pattern under root.

    Characters between two consecutive sample points answer every literal and
    range test the same way, so one per interval is enough for those; the
    common samples and the per-range witnesses cover \d, \s, \w and their
    negations. Sorted most readable first, so attack strings read "aaa!"
    rather than "\x00\x00\x00\x85".
    """
    charsets = _charsets(root)
    points = {ord(c) for c in _COMMON_SAMPLES}
    categories = set()
    for charset in charsets:
        points |= charset.sample_points()
        categories |= charset.categories()
    for charset in charsets:
        for lo, hi in charset.ranges():
            points |= _category_witnesses(lo, hi, categories)
    return tuple(sorted((chr(p) for p in points), key=_readability))


def _charsets(root) -> set[CharSet]:
    found, stack = set(), [root]
    while stack:
        node = stack.pop()
        if isinstance(node, Char):
            found.add(node.charset)
        elif isinstance(node, Seq):
            stack.extend(node.parts)
        elif isinstance(node, Alt):
            stack.extend(node.options)
        elif isinstance(node, (Group, Repeat, Atomic, Look)):
            stack.append(node.body)
        elif isinstance(node, Conditional):
            stack.extend(n for n in (node.yes, node.no) if n is not None)
    return found


def _category_witnesses(lo: int, hi: int, categories: set[str]) -> set[int]:
    r"""Near each end of a range, one character inside and one outside each
    category, so that e.g. [\u0100-\u0200] and \w are seen to overlap."""
    found = set()
    window = list(range(lo, min(hi, lo + _WITNESS_SCAN) + 1))
    window += range(max(lo, hi - _WITNESS_SCAN), hi + 1)
    for name in categories:
        for wanted in (True, False):
            for ascii_only in (True, False):
                hit = next((cp for cp in window
                            if syntax.in_category(name, chr(cp), ascii_only) == wanted), None)
                if hit is not None:
                    found.add(hit)
    return found


def _readability(ch: str) -> tuple[int, int]:
    if "a" <= ch <= "z":
        rank = 0
    elif "0" <= ch <= "9":
        rank = 1
    elif "A" <= ch <= "Z":
        rank = 2
    elif ch.isascii() and ch.isprintable() and ch != " ":
        rank = 3
    elif ch == " ":
        rank = 4
    elif ch.isprintable():
        rank = 5
    else:
        rank = 6
    return rank, ord(ch)
