"""Sentences with numbers left as fields: render them, find them in a document, rewrite them.

A fragment such as "proved a hang on {dev_proven} of {dev_vulnerable}" is rendered with
str.format to check a document, and turned into a regular expression (its fields matched by the
shape their values take) to find the stale copy in a document and rewrite it. Only the numbers
change; any wording change in the document is left for a person, and reported as not found.
"""
from __future__ import annotations

import re
import string

# The text that cannot be in a document: a field renders to it when the results do not support
# the fragment ("all N" when not all, a number missing from an older results file).
NOT_SO = "<not what the results say>"

NUMBER = r"[-+]?\d+(?:[.,]\d+)*"     # 184, 0.943, +0.1, 1,897,792; never a trailing period
_SHAPES = (
    ("_row", rf"{NUMBER}(?: \| {NUMBER})+"),            # a table row's cells
    ("_ci", rf"{NUMBER} to {NUMBER}"),                    # a confidence interval
    ("_word", rf"none|{NUMBER}"),                         # a count written as a word when 0
    ("_clean", r"no crash, no nondeterminism and no wrong fix"),
    ("_time", r"under a minute|about [^.;,()]+?(?: on \d+ vCPU)?"),
)


def _shape(field: str) -> str:
    for suffix, shape in _SHAPES:
        if field.endswith(suffix):
            return shape
    return NUMBER


def pattern_for(template: str) -> re.Pattern:
    """A regular expression matching the template with any values of the right shape."""
    parts = []
    for literal, field, _, _ in string.Formatter().parse(template):
        parts.append(re.escape(literal))
        if field is not None:
            parts.append(f"(?:{_shape(field)})")
    return re.compile("".join(parts))


def render(template: str, facts: dict) -> str:
    return template.format(**facts)


def table_after(anchor: str, template: str) -> tuple[str, str]:
    """A fragment that only counts inside the first table after the anchor sentence.

    Two tables can have identical row labels (the development and the held-out results); the
    anchor says which one a row belongs to.
    """
    return anchor, template


def _region(document: str, fragment) -> tuple[int, int] | None:
    """Where a fragment may be found: the whole document, or the table after its anchor."""
    if isinstance(fragment, str):
        return 0, len(document)
    at = document.find(fragment[0])
    table = document.find("\n|", at) if at >= 0 else -1
    if table < 0:
        return None
    end = document.find("\n\n", table + 1)
    return at, len(document) if end < 0 else end


def _template(fragment) -> str:
    return fragment if isinstance(fragment, str) else fragment[1]


def missing(fragments, facts: dict, document: str) -> list[str]:
    """The rendered fragments the document does not contain (where they belong)."""
    absent = []
    for fragment in fragments:
        text, region = render(_template(fragment), facts), _region(document, fragment)
        if region is None or text not in document[region[0]:region[1]]:
            absent.append(text)
    return absent


def rewrite(fragments, facts: dict, document: str) -> tuple[str, list[str]]:
    """The document with every stale copy of each fragment replaced by its rendering.

    Returns the new document and the fragments it could not write: their wording is not in the
    document any more, or the results do not support them (they render to NOT_SO).
    """
    unwritten = []
    for fragment in fragments:
        template = _template(fragment)
        text, region = render(template, facts), _region(document, fragment)
        if NOT_SO in text or region is None:
            unwritten.append(text)
            continue
        start, end = region
        part, count = pattern_for(template).subn(lambda _: text, document[start:end])
        document = document[:start] + part + document[end:]
        if count == 0:
            unwritten.append(text)
    return document, unwritten
