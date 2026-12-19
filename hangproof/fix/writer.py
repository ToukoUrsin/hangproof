"""Write a parse tree back as pattern text.

The rules change trees, but users need a pattern they can paste. The key
decision is to write text that re parses back to the same behaviour in every
context: alternations always get their own (?:...), a plain group is dropped
(the parser drops it too), control and non-ASCII characters become escapes,
and backreferences are wrapped so a following digit cannot extend them. The
output is a fixed point: writing the tree of a written pattern gives the same
text (tests/test_fix.py checks both properties on a corpus).
"""
from __future__ import annotations

import re
from re import _constants as C

from ..generate import REPEATS, SINGLE_CHARACTER_OPS, Tree

_AT_TEXT = {
    C.AT_BEGINNING: "^", C.AT_BEGINNING_STRING: r"\A", C.AT_BOUNDARY: r"\b",
    C.AT_NON_BOUNDARY: r"\B", C.AT_END: "$", C.AT_END_STRING: r"\Z",
}
_CATEGORY_TEXT = {
    C.CATEGORY_DIGIT: r"\d", C.CATEGORY_NOT_DIGIT: r"\D", C.CATEGORY_SPACE: r"\s",
    C.CATEGORY_NOT_SPACE: r"\S", C.CATEGORY_WORD: r"\w", C.CATEGORY_NOT_WORD: r"\W",
}
_LOOK_TEXT = {
    (C.ASSERT, 1): "(?=", (C.ASSERT, -1): "(?<=", (C.ASSERT_NOT, 1): "(?!", (C.ASSERT_NOT, -1): "(?<!",
}
_FLAG_LETTERS = (
    (C.SRE_FLAG_ASCII, "a"), (C.SRE_FLAG_IGNORECASE, "i"), (C.SRE_FLAG_LOCALE, "L"),
    (C.SRE_FLAG_MULTILINE, "m"), (C.SRE_FLAG_DOTALL, "s"), (C.SRE_FLAG_UNICODE, "u"),
    (C.SRE_FLAG_VERBOSE, "x"),
)
_REPEAT_SUFFIX = {C.MAX_REPEAT: "", C.MIN_REPEAT: "?", C.POSSESSIVE_REPEAT: "+"}
# Nodes whose text a quantifier can follow directly; anything else is wrapped in (?:...).
_ATOMS = SINGLE_CHARACTER_OPS + (C.BRANCH, C.ATOMIC_GROUP, C.GROUPREF, C.GROUPREF_EXISTS)


def write_pattern(items, tree: Tree) -> str:
    """Pattern text that re parses back to items, with tree's inline flags.

    It is compiled with the caller's flags as before, so only the flags the
    original text set inline are written out.
    """
    letters = _flag_letters(tree.inline_flags)
    prefix = f"(?{letters})" if letters else ""
    if len(items) == 1 and items[0][0] is C.BRANCH:
        # An alternation that is the whole pattern needs no group of its own.
        alternatives = items[0][1][1]
        return prefix + "|".join(write_sequence(alt, tree.group_names) for alt in alternatives)
    return prefix + write_sequence(items, tree.group_names)


def write_sequence(items, names: dict) -> str:
    return "".join(write_node(op, av, names) for op, av in items)


def write_node(op, av, names: dict) -> str:
    """One node as pattern text. Alternations always get their own (?:...),
    so a node's text never changes meaning next to its neighbours."""
    if op is C.LITERAL:
        return _escape(chr(av))
    if op is C.NOT_LITERAL:
        return f"[^{_escape(chr(av))}]"
    if op is C.ANY:
        return "."
    if op is C.IN:
        return _write_class(av)
    if op is C.BRANCH:
        return "(?:" + "|".join(write_sequence(alt, names) for alt in av[1]) + ")"
    if op is C.SUBPATTERN:
        return _write_group(av, names)
    if op in REPEATS:
        return _write_repeat(op, av, names)
    if op is C.ATOMIC_GROUP:
        return f"(?>{write_sequence(av, names)})"
    if op is C.AT:
        return _AT_TEXT[av]
    if op in (C.ASSERT, C.ASSERT_NOT):
        direction, body = av
        return _LOOK_TEXT[op, direction] + write_sequence(body, names) + ")"
    if op is C.GROUPREF:
        # (?:\1) rather than \1: a digit written right after \1 would extend the number.
        return f"(?P={names[av]})" if av in names else f"(?:\\{av})"
    if op is C.GROUPREF_EXISTS:
        group, yes, no = av
        no_text = "" if no is None else "|" + write_sequence(no, names)
        return f"(?({group}){write_sequence(yes, names)}{no_text})"
    raise ValueError(f"cannot write {op} back as pattern text")


def _write_group(av, names: dict) -> str:
    group, add_flags, del_flags, body = av
    text = write_sequence(body, names)
    if add_flags or del_flags:
        removed = f"-{_flag_letters(del_flags)}" if del_flags else ""
        text = f"(?{_flag_letters(add_flags)}{removed}:{text})"
    if group is None:
        # A plain (?:...) only groups; the parser drops it before a quantifier
        # and write_node gives alternations their own, so the body alone is enough.
        return text
    if group in names:
        return f"(?P<{names[group]}>{text})"
    return f"({text})"


def _write_repeat(op, av, names: dict) -> str:
    low, high, body = av
    text = write_sequence(body, names)
    if not _is_atom(body):
        text = f"(?:{text})"
    return text + _quantifier(low, high) + _REPEAT_SUFFIX[op]


def _is_atom(body) -> bool:
    if len(body) != 1:
        return False
    op, av = body[0]
    if op is C.SUBPATTERN:
        group, add_flags, del_flags, _ = av
        return group is not None or bool(add_flags or del_flags)
    return op in _ATOMS


def _quantifier(low: int, high: int) -> str:
    if high == C.MAXREPEAT:
        return {0: "*", 1: "+"}.get(low, f"{{{low},}}")
    if (low, high) == (0, 1):
        return "?"
    if low == high:
        return f"{{{low}}}"
    return f"{{{low},{high}}}"


def _write_class(items) -> str:
    negated = any(op is C.NEGATE for op, _ in items)
    parts = []
    for op, av in items:
        if op is C.LITERAL:
            parts.append(_escape(chr(av)))
        elif op is C.RANGE:
            parts.append(f"{_escape(chr(av[0]))}-{_escape(chr(av[1]))}")
        elif op is C.CATEGORY:
            parts.append(_CATEGORY_TEXT[av])
    if not negated and len(parts) == 1 and items[0][0] is C.CATEGORY:
        return parts[0]
    return "[" + ("^" if negated else "") + "".join(parts) + "]"


def _escape(ch: str) -> str:
    """One character as pattern text that means exactly that character.

    Control and non-ASCII characters become \\x, \\u or \\U escapes, so the
    text survives any terminal and file encoding, and re.VERBOSE (which drops
    raw whitespace) cannot change it; re.escape covers spaces and '#'.
    """
    if ch.isascii() and ch.isprintable():
        return re.escape(ch)
    code = ord(ch)
    if code <= 0xFF:
        return f"\\x{code:02x}"
    if code <= 0xFFFF:
        return f"\\u{code:04x}"
    return f"\\U{code:08x}"


def _flag_letters(flags: int) -> str:
    return "".join(letter for bit, letter in _FLAG_LETTERS if flags & bit)
