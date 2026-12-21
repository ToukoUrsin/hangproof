"""Turn verified fixes into a unified diff the user applies (git apply, patch -p1).

hangproof never edits a file. It rewrites a regex literal only when the hang was
measured (HANGS_PROVEN), the rewrite was verified equivalent, and the new text
can be written into the old literal's own quoting so that Python reads back
exactly the verified pattern. Every other site is left alone, with the reason.
"""
from __future__ import annotations

import ast
import difflib
import io
import os
import re
import tokenize
from dataclasses import dataclass

from .model import Result, Verdict
from .report import is_partial
from .scan import UNTRACED_USES

# How the scan names a use it could not trace (another module, a call it could not follow).
UNTRACED_USE = UNTRACED_USES[0][0]

# A string literal's start: an optional prefix, then the quotes it opens with.
_LITERAL_START = re.compile(r"(?P<prefix>[rRuU]?)(?P<quote>'''|\"\"\"|'|\")")
_NO_NEWLINE_MARKER = "\\ No newline at end of file\n"


@dataclass(frozen=True)
class SiteOutcome:
    """What --diff did with one regex site, for the per-site summary."""
    file: str
    line: int
    verdict: Verdict
    rewritten: bool
    reason: str = ""          # why not rewritten; for a rewritten site, an optional note
    needs_python: str = ""    # Fix.needs_python of a rewritten site: the oldest Python it needs


def rewrite_literal(literal: str, value: str) -> str | None:
    """A literal written in the style of literal (prefix and quotes) that reads back as value.

    A raw literal stays raw when the new text allows it; otherwise, and for a
    non-raw literal, every character that needs it is escaped. None when no
    such literal reads back exactly: guessing would change the program.
    """
    start = _LITERAL_START.match(literal)
    if start is None:
        return None
    prefix, quote = start["prefix"], start["quote"]
    unraw = prefix.replace("r", "").replace("R", "")
    candidates = [f"{prefix}{quote}{value}{quote}"] if unraw != prefix else []
    candidates.append(f"{unraw}{quote}{_escaped(value, quote[0])}{quote}")
    for candidate in candidates:
        if _reads_back_as(candidate, value):
            return candidate
    return None


def base_directory(paths) -> str:
    """The folder a diff's file names are written relative to.

    The one directory scanned, the folder of the one file scanned, or the
    deepest folder holding every path given. Names relative to the current
    directory would start with "../" for a folder outside it, which git
    apply refuses.
    """
    folders = [path if os.path.isdir(path) else os.path.dirname(path) or os.curdir
               for path in paths]
    if len(folders) == 1:
        return folders[0]
    return os.path.relpath(os.path.commonpath([os.path.abspath(f) for f in folders]))


def plan(root: str, checked, base: str = os.curdir) -> tuple[str, list[SiteOutcome]]:
    """The unified diff for every rewritable site, and one outcome per site.

    root is the scanned path (Site.file is relative to it when it is a
    directory); diff paths are relative to base, so the diff applies with
    patch -p1 -d base (see base_directory).
    """
    sources: dict[str, _Source | str] = {}
    edits: dict[str, dict[tuple[int, int], str]] = {}
    outcomes = []
    for site, result in checked:
        path = os.path.join(root, site.file) if os.path.isdir(root) else root
        reason = _why_not_rewritten(site, result)
        if reason is None:
            if path not in sources:
                sources[path] = _Source.read(path)
            reason = _place_edit(sources[path], site, result.fix.pattern,
                                 edits.setdefault(path, {}))
        rewritten = reason is None
        note = _rewritten_note(site) if rewritten else reason
        needs = result.fix.needs_python if rewritten else ""
        outcomes.append(SiteOutcome(site.file, site.line, result.verdict, rewritten, note, needs))
    diff = "".join(_file_diff(sources[path], spans, base)
                   for path, spans in edits.items() if spans)
    return diff, outcomes


def _rewritten_note(site) -> str:
    """What a rewritten site's account adds: why uses the scan could not see are safe too."""
    if any(use == UNTRACED_USE for use, _ in site.uses):
        return "verified for every call shape, so untraced uses are safe"
    return ""


def _why_not_rewritten(site, result: Result) -> str | None:
    if result.verdict is not Verdict.HANGS_PROVEN:
        return "no measured hang, nothing to rewrite"
    if result.fix is None:
        return "no rewrite found"
    if is_partial(result.fix):
        return "the best rewrite still hangs on a longer input (a partial, not a fix)"
    if not result.fix.verified:
        return "the rewrite was not verified equivalent"
    # Agreeing on one re.search says nothing about findall or a search from pos:
    # every way this site's pattern is used must be one the fix was checked for.
    if not site.uses:
        return "how this pattern is used was not recorded"
    unchecked = [use for use, shape in site.uses if shape not in result.fix.verified_for]
    if unchecked:
        return "fix not checked for " + ", ".join(dict.fromkeys(unchecked))
    if site.pattern_line != site.line:
        return "the pattern comes from a name other code may use; rewrite its definition by hand"
    return None


class _Source:
    """One file's text and syntax tree, read once for all its sites."""

    def __init__(self, path: str, text: str, tree: ast.Module):
        self.path, self.text, self.tree = path, text, tree
        self.lines = _lines(text)

    @classmethod
    def read(cls, path: str) -> _Source | str:
        """The parsed file, or why it cannot be rewritten safely."""
        try:
            # newline="" keeps CRLF endings, so the diff touches only the literal.
            with open(path, encoding="utf-8", newline="") as handle:
                text = handle.read()
            return cls(path, text, ast.parse(text))
        except (OSError, UnicodeDecodeError, SyntaxError, ValueError) as error:
            return f"cannot re-read the file as UTF-8 Python ({type(error).__name__})"

    def offset(self, line: int, byte_col: int) -> int:
        """Character offset of an ast position (whose column counts UTF-8 bytes)."""
        before = sum(len(text) for text in self.lines[:line - 1])
        return before + len(self.lines[line - 1].encode("utf-8")[:byte_col].decode("utf-8"))


def _place_edit(source: _Source | str, site, new_pattern: str,
                spans: dict[tuple[int, int], str]) -> str | None:
    """Record the rewrite of site's literal in spans, or say why it cannot be done."""
    if isinstance(source, str):
        return source
    node = _literal_node(source.tree, site.pattern_line, site.pattern)
    if node is None:
        return "the literal was not found again in the file"
    if isinstance(node, ast.JoinedStr):
        return "the pattern is an f-string"
    literal = ast.get_source_segment(source.text, node)
    if not _is_one_string_token(literal):
        return "the pattern is split over several adjacent literals"
    replacement = rewrite_literal(literal, new_pattern)
    if replacement is None:
        return "the rewrite cannot be written exactly in this literal's quoting"
    start = source.offset(node.lineno, node.col_offset)
    end = source.offset(node.end_lineno, node.end_col_offset)
    spans[(start, end)] = replacement
    return None


def _literal_node(tree: ast.Module, line: int, value: str) -> ast.expr | None:
    for node in ast.walk(tree):
        if getattr(node, "lineno", None) != line:
            continue
        if isinstance(node, ast.Constant) and node.value == value:
            return node
        if isinstance(node, ast.JoinedStr) and _joined_value(node) == value:
            return node
    return None


def _joined_value(node: ast.JoinedStr) -> str | None:
    parts = node.values
    if all(isinstance(part, ast.Constant) for part in parts):
        return "".join(part.value for part in parts)
    return None


def _is_one_string_token(text: str) -> bool:
    """True when text is a single string literal, not several side by side."""
    try:
        tokens = list(tokenize.generate_tokens(io.StringIO(text).readline))
    except (tokenize.TokenError, SyntaxError):
        return False
    return sum(token.type == tokenize.STRING for token in tokens) == 1


def _lines(text: str) -> list[str]:
    # Lines as Python's tokenizer counts them (\n, \r\n, \r), unlike str.splitlines,
    # which also splits at form feeds and U+2028 inside string literals.
    return io.StringIO(text, newline="").readlines()


def _escaped(value: str, quote: str) -> str:
    """The body of a non-raw literal: backslashes, the quote and unprintables escaped."""
    parts = []
    for char in value:
        if char in ("\\", quote):
            parts.append("\\" + char)
        elif char.isprintable():
            parts.append(char)
        else:
            parts.append(char.encode("unicode_escape").decode("ascii"))
    return "".join(parts)


def _reads_back_as(candidate: str, value: str) -> bool:
    if not _is_one_string_token(candidate):
        return False
    try:
        return ast.literal_eval(candidate) == value
    except (SyntaxError, ValueError):
        return False


def _file_diff(source: _Source, spans: dict[tuple[int, int], str], base: str) -> str:
    text = source.text
    # From the end backwards, so earlier offsets stay valid.
    for (start, end), replacement in sorted(spans.items(), reverse=True):
        text = text[:start] + replacement + text[end:]
    shown = os.path.relpath(source.path, base).replace(os.sep, "/")
    lines = difflib.unified_diff(source.lines, _lines(text),
                                 fromfile=f"a/{shown}", tofile=f"b/{shown}")
    # patch and git apply need the marker for a last line without a newline.
    return "".join(line if line.endswith("\n") else line + "\n" + _NO_NEWLINE_MARKER
                   for line in lines)
