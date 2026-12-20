"""The private parts of CPython's re that hangproof reads, checked at import.

hangproof analyses the tree that re._parser builds (syntax.py says why), and
re._parser is private: any Python release may change it. A changed tree
would not crash the analysis but quietly mislead it, so hangproof checks
the few things it relies on when it is imported and refuses to run,
naming the Python version, if one of them is not as expected.

The check is cheap (one small parse) and runs once per process.
"""
from __future__ import annotations

import platform
import sys

# The Python versions the whole suite has passed on (docs/PYTHON_VERSIONS.md).
TESTED_VERSIONS = ("3.11", "3.12", "3.13", "3.14", "3.15")

# Every opcode and constant the analysis and the fixer read from re._constants.
REQUIRED_CONSTANTS = (
    "LITERAL", "NOT_LITERAL", "ANY", "IN", "RANGE", "NEGATE", "CATEGORY", "BRANCH",
    "SUBPATTERN", "MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT", "ATOMIC_GROUP",
    "ASSERT", "ASSERT_NOT", "GROUPREF", "GROUPREF_EXISTS", "AT", "MAXREPEAT",
    "CATEGORY_DIGIT", "CATEGORY_NOT_DIGIT", "CATEGORY_WORD", "CATEGORY_NOT_WORD",
    "CATEGORY_SPACE", "CATEGORY_NOT_SPACE", "SRE_FLAG_IGNORECASE", "SRE_FLAG_ASCII",
    "SRE_FLAG_DOTALL", "SRE_FLAG_MULTILINE", "SRE_FLAG_UNICODE",
)

# One construct of each kind whose layout the analysis depends on, parsed
# together; SAMPLE_SHAPE is what each top-level item must look like.
SAMPLE = r"(?P<g>a)[^b-d]e*+(?>f)(?=g)(?<!h)(?(g)i|j)\1k{2,3}?"
SAMPLE_SHAPE = (
    ("SUBPATTERN", 4),          # (group, add flags, del flags, body)
    ("IN", None),               # [(NEGATE, None), (RANGE, (lo, hi))]
    ("POSSESSIVE_REPEAT", 3),   # (min, max, body)
    ("ATOMIC_GROUP", None),     # body
    ("ASSERT", 2),              # (direction, body)
    ("ASSERT_NOT", 2),
    ("GROUPREF_EXISTS", 3),     # (group, yes, no)
    ("GROUPREF", None),         # group number
    ("MIN_REPEAT", 3),
)


class UnsupportedPython(ImportError):
    """This Python's re internals are not the ones hangproof was built and tested on."""


def check_re_internals() -> None:
    """Raise UnsupportedPython, naming the Python version, unless re's private
    parser, constants and case folding table have the shape hangproof reads."""
    try:
        from re import _casefix, _parser
        from re import _constants as constants
    except ImportError as error:
        raise UnsupportedPython(_message(f"the re module has no {error.name}")) from error
    problems = shape_problems(_parser, constants, _casefix)
    if problems:
        raise UnsupportedPython(_message("; ".join(problems)))


def shape_problems(parser, constants, casefix) -> list[str]:
    """What differs from the expected shape, in words; empty when nothing does.
    Takes the three modules as arguments so a test can hand it altered ones."""
    missing = [name for name in REQUIRED_CONSTANTS if not hasattr(constants, name)]
    if missing:
        return [f"re._constants lacks {', '.join(missing)}"]
    problems = []
    if not isinstance(getattr(casefix, "_EXTRA_CASES", None), dict):
        problems.append("re._casefix._EXTRA_CASES is not a dict")
    try:
        tree = parser.parse(SAMPLE, 0)
        items = list(tree)
        groups = dict(tree.state.groupdict)
    except Exception as error:   # any failure here means the parser is not the one we know
        return problems + [f"re._parser.parse fails on a known pattern ({type(error).__name__}: {error})"]
    if groups != {"g": 1}:
        problems.append(f"re._parser records named groups as {groups!r}")
    problems += _item_problems(items, constants)
    return problems


def _item_problems(items, constants) -> list[str]:
    if len(items) != len(SAMPLE_SHAPE):
        return [f"re._parser gives {len(items)} items for a pattern that has {len(SAMPLE_SHAPE)}"]
    problems = []
    for index, ((op, argument), (name, arity)) in enumerate(zip(items, SAMPLE_SHAPE)):
        if op is not getattr(constants, name):
            problems.append(f"item {index} is {op}, not {name}")
        elif arity is not None and not (isinstance(argument, tuple) and len(argument) == arity):
            problems.append(f"{name}'s argument is {argument!r}, not a {arity}-tuple")
    return problems


def _message(problem: str) -> str:
    return (f"hangproof cannot analyse regexes on Python {platform.python_version()} "
            f"({sys.implementation.name}): {problem}. It reads CPython's private re parser, "
            f"whose shape it checks at import; tested on Python {', '.join(TESTED_VERSIONS)}.")
