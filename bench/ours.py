"""hangproof, reduced to the bench's verdict shape.

The bench runs hangproof twice per regex: once static only (its verdict, its pumps and the time
a static check costs) and once with its own proof, so that every HANGS_PROVEN claim it makes can
be checked against the bench's independent measurement of the same pumps.
"""
from __future__ import annotations

import time

from hangproof.api import add_fix, check
from hangproof.model import Verdict

from bench.measure import Attack
from bench.verdict import ABSTAIN, CLEAR, FLAGGED, ToolTimeout, ToolVerdict, deadline

STATIC_LIMIT_SECONDS = 60.0
PROOF_LIMIT_SECONDS = 600.0
# The fix search stops itself after a fixed amount of work (or its own 60 s
# safety net); this only guards against a fix search that would never return.
FIX_LIMIT_SECONDS = 300.0
_STATUS = {
    Verdict.SAFE: CLEAR,
    Verdict.CAN_HANG: FLAGGED,
    Verdict.HANGS_PROVEN: FLAGGED,
    Verdict.UNSUPPORTED: ABSTAIN,
    Verdict.INVALID: ABSTAIN,
}


def _detail(result) -> str:
    """hangproof's own words for its verdict: the steepest pump, then any construct it skipped."""
    parts = []
    if result.pumps:
        pump = result.pumps[0]
        degree = "" if pump.degree is None else f" degree {pump.degree}"
        parts.append(f"{pump.kind}{degree}")
    if result.unsupported:
        parts.append("unsupported: " + "; ".join(result.unsupported))
    return "; ".join(parts or result.notes)


def analyse(pattern: str, flags: int, mode: str) -> ToolVerdict:
    """The static verdict and every pump hangproof offers as an attack."""
    start = time.perf_counter()
    try:
        with deadline(STATIC_LIMIT_SECONDS):
            result = check(pattern, flags, mode, prove=False, fix=False)
    except ToolTimeout as error:
        return ToolVerdict(ABSTAIN, seconds=time.perf_counter() - start, detail=str(error))
    except Exception as error:  # a crash is reported as such, never as a verdict
        return ToolVerdict(ABSTAIN, seconds=time.perf_counter() - start,
                           detail=f"crash: {type(error).__name__}: {error}")
    seconds = time.perf_counter() - start
    attacks = tuple(Attack.single(p.prefix, p.pump, p.suffix) for p in result.pumps)
    return ToolVerdict(_STATUS[result.verdict], attacks, seconds, _detail(result))


def claim(pattern: str, flags: int, mode: str, fix: bool = True) -> dict:
    """What hangproof itself claims once it has run its own proof, and how long that took.

    With fix set, a proven hang also gets hangproof's fix search (see _fix_of); the spot check
    turns it off because it only compares verdicts.
    """
    start = time.perf_counter()
    try:
        with deadline(PROOF_LIMIT_SECONDS):
            result = check(pattern, flags, mode, prove=True, fix=False)
    except Exception as error:  # includes ToolTimeout
        return {"verdict": "error", "detail": f"{type(error).__name__}: {error}",
                "seconds": round(time.perf_counter() - start, 3)}
    proof = result.proof
    return {
        "verdict": result.verdict.value,
        "seconds": round(time.perf_counter() - start, 3),
        "growth": proof.growth if proof else None,
        "longest_input": max((chars for chars, _ in proof.curve), default=0) if proof else 0,
        **(_fix_of(result) if fix and result.verdict is Verdict.HANGS_PROVEN else {}),
    }


def _fix_of(result) -> dict:
    """The fix search on a proven hang, reusing its pumps and proof: "fix" is
    "verified" (means the same on every test string and no longer hangs),
    "partial" (means the same but still hangs, or its hang check could not
    finish), "unverified" (results differ, or too little evidence) or "none";
    "fix_exact" says every step of a verified fix is a rule with a proof."""
    start = time.perf_counter()
    try:
        with deadline(FIX_LIMIT_SECONDS):
            fix = add_fix(result).fix
    except Exception as error:  # includes ToolTimeout
        return {"fix": "error", "fix_detail": f"{type(error).__name__}: {error}",
                "fix_seconds": round(time.perf_counter() - start, 3)}
    if fix is None:
        kind = "none"
    elif fix.verified:
        kind = "verified"
    elif (fix.shortfall or "").startswith(("partial:", "not measured: the hang check")):
        kind = "partial"
    else:
        kind = "unverified"
    return {"fix": kind, "fix_exact": kind == "verified" and all(step.exact for step in fix.steps),
            "fix_seconds": round(time.perf_counter() - start, 3)}
