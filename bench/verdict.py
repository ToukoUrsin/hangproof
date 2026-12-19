"""The one verdict shape every tool is reduced to, and a wall-clock guard for running tools."""
from __future__ import annotations

import signal
from contextlib import contextmanager
from dataclasses import dataclass

from bench.measure import Attack

FLAGGED = "flagged"   # the tool says the regex can hang
CLEAR = "clear"       # the tool says it cannot
ABSTAIN = "abstain"   # the tool gave no verdict (unsupported construct, parse error, its own timeout)


@dataclass(frozen=True)
class ToolVerdict:
    status: str
    attacks: tuple[Attack, ...] = ()
    seconds: float = 0.0
    detail: str = ""


class ToolTimeout(Exception):
    """A tool's analysis ran past its wall-clock limit."""


@contextmanager
def deadline(seconds: float):
    """Raise ToolTimeout inside the block after seconds of wall time.

    The analyses we guard are pure Python loops, which a signal interrupts between bytecodes, so
    one runaway product construction cannot stall the whole bench. (A C-level re call would not
    be interrupted; those only run in killable child processes, see bench.measure.)
    """
    def expire(signum, frame):
        raise ToolTimeout(f"no verdict within {seconds:g} s")

    previous = signal.signal(signal.SIGALRM, expire)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)
