"""Suggest a rewrite that cannot hang, and check that it means the same.

A rewrite is only offered with evidence (verify.py): the attack that hung must
now run in under 10 ms, the old and new patterns must agree on thousands of
generated strings, and what a fresh analysis still finds in the rewrite is
measured and reported as its residual. A rewrite in which the prover still
finds a hang, or whose hang check stops short of the input cap, is never the
fix: it is shown, with that shortfall, only when nothing better exists. A candidate that is fast but disagrees
is still returned, with verified False and a counterexample, so a report can
say why no safe rewrite was found.

Layout: rules/ holds one module per rewrite rule with its proof of
exactness; writer.py turns a rewritten tree back into pattern text;
verify.py gathers the evidence; tree.py holds the shared tree helpers (and
hangproof/firstchars.py the character sets the rules compare). The key
decision lives here: rewrites that keep meaning by construction are tried
before the atomic group, which does not.
"""
from __future__ import annotations

import math
import time
from dataclasses import dataclass, replace

from ..sre_tree import parse_tree
from ..model import FINITE, MODES, Fix
from ..prove import ChildMatcher
from .rules import candidates
from .verify import FAST_S, OutOfWork, Residual, SearchStopped, Verifier
from .tree import NEW_SYNTAX_PYTHON, needs_python
from .writer import write_pattern

__all__ = ["DEFAULT_ATTACK_CHARS", "FAST_S", "FIX_SAFETY_NET_S", "FIX_WORK_LIMIT", "FixSearch",
           "search", "suggest"]

# The attack length used when the caller does not pass the length that hung:
# long enough that a rewrite which is merely quadratic instead of exponential
# (5,000 squared steps) still misses the 10 ms bar.
DEFAULT_ATTACK_CHARS = 5_000
# The fix search's budget, in strings run in the child: the same point of the
# search on every machine, so the same input gets the same fix anywhere.
# Measured 2026-12-20 on the development set's 230 proven regexes: the
# longest complete search ran 89,858 strings (14.5 s on one E2B vCPU), so
# every one of them finishes, with room for the README examples.
FIX_WORK_LIMIT = 150_000
# A wall-clock safety net on top, generous enough that only a very slow or
# busy machine ever reaches it; reaching it is reported as such.
FIX_SAFETY_NET_S = 60.0
NOT_MEASURED = "not measured: the fix search stopped first"
WORK_LIMIT = "work limit"
TIME_LIMIT = "time limit"


@dataclass(frozen=True)
class FixSearch:
    """What the fix search found, and which limit, if any, cut it short."""

    fix: Fix | None
    stopped_after: float | None = None   # seconds, when a limit stopped the search
    stopped_by: str | None = None        # WORK_LIMIT or TIME_LIMIT
    work: int = 0                        # strings run in the child
    work_limit: int = FIX_WORK_LIMIT
    safety_net_s: float = FIX_SAFETY_NET_S

    @property
    def note(self) -> str | None:
        """One honest line for a report when the search was cut short."""
        if self.stopped_by == WORK_LIMIT:
            return (f"fix search stopped at its work limit ({self.work_limit:,} strings run): "
                    "rewrites not yet checked were not tried")
        if self.stopped_by == TIME_LIMIT:
            return (f"fix search stopped after {self.stopped_after:.0f} s by its "
                    f"{self.safety_net_s:g} s safety net (a slow or busy machine): "
                    "rewrites not yet checked were not tried")
        return None


def suggest(pattern: str, flags: int, mode: str, pumps, samples: int = 5000, seed: int = 0,
            attack_chars: int = DEFAULT_ATTACK_CHARS, work_limit: int = FIX_WORK_LIMIT,
            deadline_s: float = FIX_SAFETY_NET_S,
            target_python: tuple[int, int] | None = None) -> Fix | None:
    """The fix that search() finds; see there."""
    return search(pattern, flags, mode, pumps, samples, seed, attack_chars, work_limit,
                  deadline_s, target_python).fix


def search(pattern: str, flags: int, mode: str, pumps, samples: int = 5000, seed: int = 0,
           attack_chars: int = DEFAULT_ATTACK_CHARS, work_limit: int = FIX_WORK_LIMIT,
           deadline_s: float = FIX_SAFETY_NET_S,
           target_python: tuple[int, int] | None = None) -> FixSearch:
    """Find a rewrite of pattern that defuses every pump and means the same.

    attack_chars is the attack length the rewrite must survive in under
    FAST_S; pass the length at which the proof hung. The fix is the first
    verified rewrite that a fresh analysis finds safe; else, of all verified
    rewrites, the one whose residual ranks best (Residual.outranks: measured
    time at one length, then static degree); else the fast candidate with
    the fewest disagreements (verified False, with a counterexample); None
    when no candidate even defuses the attacks. The search stops after
    work_limit strings run in the child, or at the deadline_s safety net;
    stopped_by then says which, and the fix is the best found so far.

    target_python (major, minor) is the oldest Python the rewrite must
    compile on; below 3.11 no rewrite with possessive quantifiers or atomic
    groups is offered. None means the running interpreter. The rewrite is
    always verified on the running interpreter, and Fix.needs_python says
    which Python it needs.
    """
    if mode not in MODES:
        raise ValueError(f"mode must be one of {', '.join(MODES)}, not {mode!r}")
    if not (math.isfinite(deadline_s) and deadline_s > 0):
        raise ValueError("deadline_s must be a positive number of seconds")
    pumps = tuple(pumps)
    if any(not pump.pump and pump.kind != FINITE for pump in pumps):
        raise ValueError("a growing pump's string is empty, so its attack cannot grow")
    if not pumps:
        return FixSearch(None)
    tree = parse_tree(pattern, flags)
    started = time.monotonic()
    choice = _Choice()
    limits = dict(work_limit=work_limit, safety_net_s=deadline_s)
    with ChildMatcher() as child:
        verifier = None
        try:
            verifier = Verifier(pattern, flags, mode, pumps, samples, seed, attack_chars, child,
                                deadline=started + deadline_s, work_limit=work_limit)
            modern = target_python is None or tuple(target_python) >= NEW_SYNTAX_PYTHON
            _try_candidates(tree, mode, verifier, choice, modern)
        except SearchStopped as stop:
            stopped_by = WORK_LIMIT if isinstance(stop, OutOfWork) else TIME_LIMIT
            work = 0 if verifier is None else verifier.work
            return _stopped(FixSearch(choice.best_so_far(), time.monotonic() - started,
                                      stopped_by, work, **limits))
        return FixSearch(choice.final(verifier), work=verifier.work, **limits)


def _stopped(result: FixSearch) -> FixSearch:
    """The search cut short: the fix found so far says so too, for callers of suggest()."""
    if result.fix is None:
        return result
    return replace(result, fix=replace(result.fix, how=f"{result.fix.how}; {result.note}"))


def _try_candidates(tree, mode: str, verifier: Verifier, choice: _Choice,
                    modern: bool = True) -> None:
    """Check each candidate in order until one is verified and safe; with
    modern False, only candidates that Pythons before 3.11 compile."""
    tried = {verifier.pattern, write_pattern(tree.items, tree)}
    for rewrite in candidates(tree, mode, modern):
        candidate = write_pattern(rewrite.items, tree)
        needs = needs_python(rewrite.items)
        if candidate in tried or (needs and not modern):
            continue
        tried.add(candidate)
        fix = verifier.check(candidate, rewrite.steps)
        if fix is None:
            continue
        fix = replace(fix, needs_python=needs)
        if not fix.verified:
            choice.offer_unverified(fix)
            continue
        try:
            remaining = verifier.residual(candidate)
            shortfall = verifier.hang_shortfall(candidate, remaining)
        except SearchStopped:
            choice.offer_unmeasured(fix)
            raise
        if shortfall is not None:
            choice.offer_partial(fix, remaining, shortfall)
        elif choice.offer_verified(fix, remaining):
            return


class _Choice:
    """The best fix seen so far: verified ones that no longer hang, ranked by
    residual; else the best rewrite that means the same but still hangs,
    labelled partial; else the unverified one with the fewest disagreements."""

    def __init__(self) -> None:
        self.best: Fix | None = None
        self.best_residual: Residual | None = None
        self.partial: Fix | None = None
        self.partial_residual: Residual | None = None
        self.closest: Fix | None = None

    def offer_verified(self, fix: Fix, remaining: Residual) -> bool:
        """Keep fix if it ranks best; True when it is safe, which ends the search."""
        if self.best_residual is None or remaining.outranks(self.best_residual):
            self.best, self.best_residual = replace(fix, residual=remaining.text), remaining
        return remaining.text == "safe"

    def offer_partial(self, fix: Fix, remaining: Residual, shortfall: str) -> None:
        """A rewrite that means the same and defuses the attack found, yet
        still hangs, or whose hang check could not finish: never the fix
        (its shortfall makes it unverified), but shown when nothing better
        is found."""
        if self.partial_residual is None or remaining.outranks(self.partial_residual):
            self.partial = replace(fix, residual=remaining.text, shortfall=shortfall)
            self.partial_residual = remaining

    def offer_unmeasured(self, fix: Fix) -> None:
        """A verified fix whose residual the deadline cut off: kept if nothing better was found."""
        if self.best is None:
            self.best = replace(fix, residual=NOT_MEASURED)

    def offer_unverified(self, fix: Fix) -> None:
        if self.closest is None or fix.disagreed < self.closest.disagreed:
            self.closest = fix

    def best_so_far(self) -> Fix | None:
        """The pick when the deadline struck: no time is left to measure more."""
        if self.best is not None or self.partial is not None:
            return self.best or self.partial
        if self.closest is None:
            return None
        return replace(self.closest, residual=NOT_MEASURED)

    def final(self, verifier: Verifier) -> Fix | None:
        """The pick after every candidate was checked."""
        if self.best is not None or self.partial is not None or self.closest is None:
            return self.best or self.partial
        try:
            residual = verifier.residual(self.closest.pattern).text
        except SearchStopped:
            residual = NOT_MEASURED
        return replace(self.closest, residual=residual)
