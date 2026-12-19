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
from dataclasses import replace

from ..generate import parse_tree
from ..model import Fix
from ..prove import MODES, ChildMatcher
from .rules import candidates
from .verify import FAST_S, Verifier
from .writer import write_pattern

__all__ = ["DEFAULT_ATTACK_CHARS", "FAST_S", "suggest"]

# The attack length used when the caller does not pass the length that hung:
# long enough that a rewrite which is merely quadratic instead of exponential
# (5,000 squared steps) still misses the 10 ms bar.
DEFAULT_ATTACK_CHARS = 5_000
# Residual times under a millisecond are noise when ranking rewrites.
RESIDUAL_FLOOR_S = 0.001


def suggest(pattern: str, flags: int, mode: str, pumps, samples: int = 5000, seed: int = 0,
            attack_chars: int = DEFAULT_ATTACK_CHARS) -> Fix | None:
    """Find a rewrite of pattern that defuses every pump and means the same.

    attack_chars is the attack length the rewrite must survive in under
    FAST_S; pass the length at which the proof hung. Returns the first
    verified rewrite that a fresh analysis finds safe; else the verified
    rewrite that runs the attacks still found in it fastest (its residual
    says how fast, even when that is still slow); else the fast
    candidate with the fewest disagreements (verified False, with a
    counterexample); None when no candidate even defuses the attacks.
    """
    if mode not in MODES:
        raise ValueError(f"mode must be one of {', '.join(MODES)}, not {mode!r}")
    pumps = tuple(pumps)
    if any(not pump.pump for pump in pumps):
        raise ValueError("a pump string is empty, so its attack cannot grow")
    if not pumps:
        return None
    tree = parse_tree(pattern, flags)
    tried = {pattern}
    best = closest = None
    best_seconds = math.inf
    with ChildMatcher() as child:
        verifier = Verifier(pattern, flags, mode, pumps, samples, seed, attack_chars, child)
        for rewrite in candidates(tree, mode):
            candidate = write_pattern(rewrite.items, tree)
            if candidate in tried:
                continue
            tried.add(candidate)
            fix = verifier.check(candidate, rewrite.how)
            if fix is None:
                continue
            if not fix.verified:
                if closest is None or fix.disagreed < closest.disagreed:
                    closest = fix
                continue
            remaining, seconds = verifier.residual(candidate)
            if remaining == "safe":
                return replace(fix, residual=remaining)
            # Times under a millisecond are noise; only a clear speed-up replaces an earlier pick,
            # so the rewrite with the lowest measured residual wins.
            if best is None or (best_seconds > RESIDUAL_FLOOR_S and seconds < best_seconds / 2):
                best, best_seconds = replace(fix, residual=remaining), seconds
        if best is None and closest is not None:
            best = replace(closest, residual=verifier.residual(closest.pattern)[0])
    return best
