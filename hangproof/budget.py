"""The budget every stage of the analysis spends from.

The key decision: the limit counts units of work, not seconds, so that a
pattern gets the same verdict on any machine; a wall-clock cap remains only
as a safety net, reported apart because it is the one machine-dependent stop.
"""
from __future__ import annotations

import time
from contextlib import contextmanager

CLOCK_CHECK_EVERY = 1024   # units between two looks at the clock


class BudgetExceeded(Exception):
    """The analysis ran out of work, size or time; nothing may be claimed safe.
    The argument says which: "work", "size" or "time"."""


class Budget:
    """How much the analysis may do, shared by every stage.

    The limit counts units of work (a state explored, a character simulated),
    not seconds: the same pattern then gets the same verdict on a fast desktop
    and on a laptop on battery, which a wall-clock budget cannot promise. A
    much larger wall-clock cap stays as a safety net, so that no input can
    make the analyser itself hang (a ReDoS checker that hangs is the worst
    bug); reaching it is reported apart, because it depends on the machine."""

    def __init__(self, work_limit: int, seconds_cap: float) -> None:
        self.work_limit = work_limit
        self.used = 0
        self._deadline = time.monotonic() + seconds_cap

    def check(self) -> None:
        """Spend one unit of work."""
        self.spend(1)

    def exhausted(self) -> bool:
        return self.used > self.work_limit

    def seconds_left(self) -> float:
        """What is left of the wall-clock cap."""
        return max(0.0, self._deadline - time.monotonic())

    @contextmanager
    def portion(self, fraction: float):
        """Within the block, only fraction of the work left may be spent."""
        saved = self.work_limit
        self.work_limit = min(saved, self.used + int((saved - self.used) * fraction))
        try:
            yield
        finally:
            self.work_limit = saved

    def spend(self, units: int) -> None:
        """Spend units of work at once: the inner loops (edges looked at,
        successor tuples built) report what they did, so that a unit costs
        about the same time whatever the pattern."""
        before = self.used
        self.used += units
        if self.used > self.work_limit:
            raise BudgetExceeded("work")
        # reading the clock on every unit would cost more than the unit itself
        if self.used // CLOCK_CHECK_EVERY != before // CLOCK_CHECK_EVERY \
                and time.monotonic() > self._deadline:
            raise BudgetExceeded("time")
