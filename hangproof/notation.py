"""Spot a regex pasted with its source-code notation still on, and say what was probably meant.

People copy regexes out of code: a JavaScript literal with its slashes, a Python raw
string with its r and quotes, a Java or non-raw Python string with every backslash
doubled. Analysed as given, those are different regexes (usually harmless ones), so a
SAFE verdict would answer the wrong question. A hint never rewrites the input: the
pattern as given is what is analysed, proved and fixed, because it may really be meant
that way; api.check adds a note on the probably-meant pattern, with its own static
verdict and the command that checks it.
"""
from __future__ import annotations

import ast
import re
import shlex
from dataclasses import dataclass

# JavaScript flags with a Python equivalent; g, y, d, u and v change how the regex is
# called or are already Python's default, so they have no letter here.
_JS_FLAG_LETTERS = {"i": "I", "m": "M", "s": "S"}
_FLAG_BITS = {"I": re.IGNORECASE, "M": re.MULTILINE, "S": re.DOTALL}

_JS_LITERAL = re.compile(r"/(?P<body>.+)/(?P<flags>[dgimsuvy]*)", re.DOTALL)
_RAW_STRING = re.compile(r"(?:[rR][bB]?|[bB][rR])(?P<quote>'''|\"\"\"|'|\")(?s:.*)(?P=quote)")
_BACKSLASH_RUN = re.compile(r"\\+")
# Two backslashes before a character that a single one would make a regex escape.
_DOUBLED_ESCAPE = re.compile(r"\\\\[wWsSdDbBAZ.()\[\]{}+*?|^$]")


@dataclass(frozen=True)
class Hint:
    """The regex a pasted pattern probably wraps, and the note that says so."""
    meant: str
    flags: int        # flags the notation carried (JavaScript's i, m, s)
    note: str


def notation_hint(pattern: str) -> Hint | None:
    """What pattern probably means when it looks like source notation around a regex."""
    for spot in (_javascript_literal, _python_raw_string, _doubled_backslashes):
        found = spot(pattern)
        if found is not None:
            what, meant, flag_letters = found
            flags = 0
            for letter in flag_letters:
                flags |= _FLAG_BITS[letter]
            return Hint(meant, flags, _note(what, meant, flag_letters))
    return None


def _javascript_literal(pattern: str):
    match = _JS_LITERAL.fullmatch(pattern)
    if match is None:
        return None
    body, flags = match["body"], match["flags"]
    # /users/ is a common regex for a URL path; only flags or anchors inside the
    # slashes make the literal reading likely enough to mention.
    if not (flags or body.startswith("^") or body.endswith("$")):
        return None
    letters = "".join(_JS_FLAG_LETTERS[flag] for flag in flags if flag in _JS_FLAG_LETTERS)
    return _if_valid("a JavaScript regex literal", body, letters)


def _python_raw_string(pattern: str):
    # Only raw strings: a plain quoted pattern such as '[^']*' is a real regex for
    # quoted text, while r'...' around a regex is almost surely pasted source.
    if _RAW_STRING.fullmatch(pattern) is None:
        return None
    try:
        value = ast.literal_eval(pattern)
    except (SyntaxError, ValueError):
        return None
    if isinstance(value, bytes):
        value = value.decode("latin-1")
    return _if_valid("a Python raw string with its r and quotes", value, "")


def _doubled_backslashes(pattern: str):
    # An odd run means at least one backslash is single, so the doubling is not
    # the whole story; a lone pair before a plain letter is too weak a sign.
    runs = _BACKSLASH_RUN.findall(pattern)
    if not runs or any(len(run) % 2 for run in runs) or not _DOUBLED_ESCAPE.search(pattern):
        return None
    meant = pattern.replace("\\\\", "\\")
    return _if_valid("a regex with every backslash doubled, as in a Java or non-raw Python "
                     "string", meant, "")


def _if_valid(what: str, meant: str, flag_letters: str):
    try:
        re.compile(meant)
    except (re.error, RecursionError, OverflowError):
        return None
    return what, meant, flag_letters


def _note(what: str, meant: str, flag_letters: str) -> str:
    flags = f" --flags {flag_letters}" if flag_letters else ""
    # A pattern starting with - would be read as an option without the -- before it.
    separator = "-- " if meant.startswith("-") else ""
    command = f"python3 -m hangproof check{flags} {separator}{shlex.quote(meant)}"
    return f"this looks like {what}; did you mean {meant} ? (check it with: {command})"
