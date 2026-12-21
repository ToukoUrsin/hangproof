"""The rewrite rules, one module each, and the order they are tried in.

Every rule maps a parse tree to a Rewrite (or None when it does not apply).
All but the atomic group keep meaning by construction, with the proof in the
rule's docstring; the verifier then checks each rewrite on real strings
anyway, so a mistake in a proof shows up as a counterexample, not a wrong fix.
"""
from __future__ import annotations

from dataclasses import replace
from functools import partial

from ...sre_tree import Tree
from ..tree import Rewrite
from .alternation import alternation_rewrite
from .atomic import atomic_rewrites
from .collapse import collapse_rewrite
from .delimiter import first_delimiter_rewrite
from .possessive import possessive_rewrite
from .search_start import search_start_rewrite

__all__ = ["alternation_rewrite", "atomic_rewrites", "candidates", "collapse_rewrite",
           "combined_rewrite",
           "first_delimiter_rewrite", "possessive_rewrite", "search_start_rewrite"]


def candidates(tree: Tree, mode: str, modern: bool = True):
    """Every rewrite to try, most certain first: the exact rules alone, then
    combined, then the atomic groups that only the differential test can vouch for.

    modern=False leaves out what only Python 3.11+ compiles (possessive
    quantifiers, atomic groups): the possessive and atomic rules, and the
    first-delimiter scan written greedy instead.
    """
    exact = (alternation_rewrite(tree), collapse_rewrite(tree),
             first_delimiter_rewrite(tree, mode, possessive=modern),
             possessive_rewrite(tree) if modern else None, search_start_rewrite(tree, mode),
             combined_rewrite(tree, mode, modern))
    yield from (rewrite for rewrite in exact if rewrite is not None)
    if modern:
        yield from atomic_rewrites(tree)


def _first_proven_atomic(tree: Tree) -> Rewrite | None:
    return next((rewrite for rewrite in atomic_rewrites(tree)
                 if all(step.exact for step in rewrite.steps)), None)


def combined_rewrite(tree: Tree, mode: str, modern: bool = True) -> Rewrite | None:
    """The exact rewrites applied in turn. Each keeps meaning, so their
    composition does; some hangs need several, e.g. .*.*=.* under search
    needs .*.* collapsed, the start guarded and the last .* possessive.

    Alternations are simplified first, since merging alternatives into one
    class can expose a collapse of nested repeats. The start is guarded
    before scans are cut short or made possessive because the guard's proof
    relies on the leading repeat still trying every count. modern=False
    keeps to what Pythons before 3.11 compile (see candidates).
    """
    current, applied = tree, []
    rules = (alternation_rewrite, collapse_rewrite, partial(search_start_rewrite, mode=mode),
             partial(first_delimiter_rewrite, mode=mode, possessive=modern))
    rules += (possessive_rewrite,) if modern else ()
    for rule in rules:
        rewrite = rule(current)
        if rewrite is not None:
            current = replace(current, items=rewrite.items)
            applied.append(rewrite)
    # Last, the atomic groups whose proof holds: they rest only on the loop's
    # body and on what follows it, which the rules above do not make wider.
    proven = _first_proven_atomic(current) if modern else None
    while proven is not None:
        current = replace(current, items=proven.items)
        applied.append(proven)
        proven = _first_proven_atomic(current)
    if len(applied) < 2:
        return None
    return Rewrite(current.items, tuple(step for rewrite in applied for step in rewrite.steps))
