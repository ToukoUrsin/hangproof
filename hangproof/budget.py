"""The budget every stage of the analysis spends from.
See docs/DESIGN.md, "budget.py: work units and the safety net".

What it computes: whether the analysis may go on. The inner loops report the
work they do in units (an edge looked at, a product state built, a character
simulated); past the work limit the analysis stops with BudgetExceeded and
the pattern is reported as not fully analysed, never as safe. A stage can be
given a portion of what is left (the EDA search gets half).

The key decision: the limit counts units of work, not seconds, so that a
pattern gets the same verdict on any machine; a cap in seconds of CPU remains
only as a safety net, reported apart because it is the one machine-dependent
stop. CPU, not wall time, so that a busy machine does not stop an analysis
early; the wall clock backs it up, WALL_BACKSTOP_FACTOR times longer. This is
the project's own design, with no outside reference.
"""
from __future__ import annotations

import time
from contextlib import contextmanager

CLOCK_CHECK_EVERY = 1024   # units between two looks at the clock
# The safety net counts this process's CPU time, so a machine busy with other
# work does not stop an analysis early (on a shared 4-core box at load 10, an
# analysis needing 2.5 s of CPU took over 10 s of wall time and lost its
# pump). The wall clock only backs it up, this many times larger, so that an
# analysis starved of CPU still ends: at load 30 on 4 cores a process gets
# about a tenth of a core, so a smaller factor would stop runs that would
# have finished.
WALL_BACKSTOP_FACTOR = 10


class BudgetExceeded(Exception):
    """The analysis ran out of work, size or time; nothing may be claimed safe.
    The argument says which: "work", "size" or "time"."""


class Budget:
    """How much the analysis may do, shared by every stage.

    The limit counts units of work (a state explored, a character simulated),
    not seconds: the same pattern then gets the same verdict on a fast desktop
    and on a laptop on battery, which a wall-clock budget cannot promise. A
    much larger cap in CPU seconds stays as a safety net, so that no input
    can make the analyser itself hang (a ReDoS checker that hangs is the
    worst bug); reaching it is reported apart, because it depends on the
    machine."""

    def __init__(self, work_limit: int, seconds_cap: float) -> None:
        self.work_limit = work_limit
        self.used = 0
        self._cpu_deadline = time.process_time() + seconds_cap
        self._wall_deadline = time.monotonic() + WALL_BACKSTOP_FACTOR * seconds_cap

    def check(self) -> None:
        """Spend one unit of work."""
        self.spend(1)

    def exhausted(self) -> bool:
        return self.used > self.work_limit

    def seconds_left(self) -> float:
        """What is left of the cap, in CPU seconds."""
        return max(0.0, min(self._cpu_deadline - time.process_time(),
                            (self._wall_deadline - time.monotonic()) / WALL_BACKSTOP_FACTOR))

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
        if self.used // CLOCK_CHECK_EVERY != before // CLOCK_CHECK_EVERY and self._out_of_time():
            raise BudgetExceeded("time")

    def _out_of_time(self) -> bool:
        return (time.process_time() > self._cpu_deadline
                or time.monotonic() > self._wall_deadline)
