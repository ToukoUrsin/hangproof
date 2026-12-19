"""Suggest a rewrite that cannot hang, and check that it means the same.

A rewrite is only offered with evidence (verify.py): the attack that hung must
now run in under 10 ms, the old and new patterns must agree on thousands of
generated strings, and what a fresh analysis still finds in the rewrite is
measured and reported as its residual. A candidate that is fast but disagrees
is still returned, with verified False and a counterexample, so a report can
say why no safe rewrite was found.

Layout: rules/ holds one module per rewrite rule with its proof of
exactness; writer.py turns a rewritten tree back into pattern text;
verify.py gathers the evidence; tree.py and firstchars.py are the shared
tree helpers. The key decision lives here: rewrites that keep meaning by
construction are tried before the atomic group, which does not.
"""
from __future__ import annotations

import math
import time
from dataclasses import dataclass, replace

from ..sre_tree import parse_tree
from ..model import MODES, Fix
from ..prove import ChildMatcher
from .rules import candidates
from .verify import FAST_S, OutOfTime, Residual, Verifier
from .writer import write_pattern

__all__ = ["DEFAULT_ATTACK_CHARS", "FAST_S", "FIX_DEADLINE_S", "FixSearch", "search", "suggest"]

# The attack length used when the caller does not pass the length that hung:
# long enough that a rewrite which is merely quadratic instead of exponential
# (5,000 squared steps) still misses the 10 ms bar.
DEFAULT_ATTACK_CHARS = 5_000
# The whole fix search, every measurement included, ends within this many
# seconds: a pattern that hangs on its own test strings must not hang us.
FIX_DEADLINE_S = 10.0
NOT_MEASURED = "not measured: the fix search ran out of time"


@dataclass(frozen=True)
class FixSearch:
    """What the fix search found, and whether its deadline cut it short."""

    fix: Fix | None
    stopped_after: float | None = None   # seconds, when the deadline stopped the search

    @property
    def note(self) -> str | None:
        """One honest line for a report when the search was cut short."""
        if self.stopped_after is None:
            return None
        return (f"fix search stopped after {self.stopped_after:.0f} s: "
                "rewrites not yet checked were not tried")


def suggest(pattern: str, flags: int, mode: str, pumps, samples: int = 5000, seed: int = 0,
            attack_chars: int = DEFAULT_ATTACK_CHARS,
            deadline_s: float = FIX_DEADLINE_S) -> Fix | None:
    """The fix that search() finds; see there."""
    return search(pattern, flags, mode, pumps, samples, seed, attack_chars, deadline_s).fix


def search(pattern: str, flags: int, mode: str, pumps, samples: int = 5000, seed: int = 0,
           attack_chars: int = DEFAULT_ATTACK_CHARS,
           deadline_s: float = FIX_DEADLINE_S) -> FixSearch:
    """Find a rewrite of pattern that defuses every pump and means the same.

    attack_chars is the attack length the rewrite must survive in under
    FAST_S; pass the length at which the proof hung. The fix is the first
    verified rewrite that a fresh analysis finds safe; else, of all verified
    rewrites, the one whose residual ranks best (Residual.outranks: measured
    time at one length, then static degree); else the fast candidate with
    the fewest disagreements (verified False, with a counterexample); None
    when no candidate even defuses the attacks. The whole search, every
    measurement included, ends within deadline_s seconds; when that cuts it
    short, stopped_after says after how long, and the fix is the best found.
    """
    if mode not in MODES:
        raise ValueError(f"mode must be one of {', '.join(MODES)}, not {mode!r}")
    if not (math.isfinite(deadline_s) and deadline_s > 0):
        raise ValueError("deadline_s must be a positive number of seconds")
    pumps = tuple(pumps)
    if any(not pump.pump for pump in pumps):
        raise ValueError("a pump string is empty, so its attack cannot grow")
    if not pumps:
        return FixSearch(None)
    tree = parse_tree(pattern, flags)
    started = time.monotonic()
    choice = _Choice()
    with ChildMatcher() as child:
        try:
            verifier = Verifier(pattern, flags, mode, pumps, samples, seed, attack_chars, child,
                                deadline=started + deadline_s)
            _try_candidates(tree, mode, verifier, choice)
        except OutOfTime:
            return _stopped(choice.best_so_far(), time.monotonic() - started)
        return FixSearch(choice.final(verifier))


def _stopped(fix: Fix | None, seconds: float) -> FixSearch:
    """The search cut short: the fix found so far says so too, for callers of suggest()."""
    search_result = FixSearch(fix, seconds)
    if fix is None:
        return search_result
    return FixSearch(replace(fix, how=f"{fix.how}; {search_result.note}"), seconds)


def _try_candidates(tree, mode: str, verifier: Verifier, choice: _Choice) -> None:
    """Check each candidate in order until one is verified and safe."""
    tried = {verifier.pattern, write_pattern(tree.items, tree)}
    for rewrite in candidates(tree, mode):
        candidate = write_pattern(rewrite.items, tree)
        if candidate in tried:
            continue
        tried.add(candidate)
        fix = verifier.check(candidate, rewrite.steps)
        if fix is None:
            continue
        if not fix.verified:
            choice.offer_unverified(fix)
            continue
        try:
            remaining = verifier.residual(candidate)
        except OutOfTime:
            choice.offer_unmeasured(fix)
            raise
        if choice.offer_verified(fix, remaining):
            return


class _Choice:
    """The best fix seen so far: verified ones ranked by residual, else the
    unverified one with the fewest disagreements."""

    def __init__(self) -> None:
        self.best: Fix | None = None
        self.best_residual: Residual | None = None
        self.closest: Fix | None = None

    def offer_verified(self, fix: Fix, remaining: Residual) -> bool:
        """Keep fix if it ranks best; True when it is safe, which ends the search."""
        if self.best_residual is None or remaining.outranks(self.best_residual):
            self.best, self.best_residual = replace(fix, residual=remaining.text), remaining
        return remaining.text == "safe"

    def offer_unmeasured(self, fix: Fix) -> None:
        """A verified fix whose residual the deadline cut off: kept if nothing better was found."""
        if self.best is None:
            self.best = replace(fix, residual=NOT_MEASURED)

    def offer_unverified(self, fix: Fix) -> None:
        if self.closest is None or fix.disagreed < self.closest.disagreed:
            self.closest = fix

    def best_so_far(self) -> Fix | None:
        """The pick when the deadline struck: no time is left to measure more."""
        if self.best is not None:
            return self.best
        if self.closest is None:
            return None
        return replace(self.closest, residual=NOT_MEASURED)

    def final(self, verifier: Verifier) -> Fix | None:
        """The pick after every candidate was checked."""
        if self.best is not None or self.closest is None:
            return self.best
        try:
            residual = verifier.residual(self.closest.pattern).text
        except OutOfTime:
            residual = NOT_MEASURED
        return replace(self.closest, residual=residual)
