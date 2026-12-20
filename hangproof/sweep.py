"""A measured safety net for a SAFE verdict: generic attacks, timed in CPython's re.

The analysis can miss a pump (every static method has blind spots), and a
SAFE verdict is otherwise never measured. Before SAFE stands, this module
times a small, fixed family of generic attacks in the same CPU-limited child
the prover uses: a unit repeated, then a character that makes the match
fail, at lengths doubling from 64 up to 50,000 characters. The units are
built from one character of each class the pattern tells apart (from the
engine's alphabet), alone, with a space or comma after it, and in pairs.

An attack that turns heavy (a short string costing SCREEN_CPU_S of CPU) or
grows at least x3 per doubling twice in a row is handed to the prover; a
measured run past the budget makes it a proven hang. The sweep itself is
bounded by a wall-clock deadline and a cap on the number of attacks.
"""
from __future__ import annotations

import math
import time
from dataclasses import dataclass, replace
from itertools import permutations
from re import _constants as C

from .model import EXPONENTIAL, POLYNOMIAL, Proof, Pump
from .prove import FIT_POINTS, NOISE_FLOOR_S, ChildMatcher, polynomial_degree, prove
from .sre_tree import (SINGLE_CHARACTER_OPS, accepts, children, parse_tree, sample_alphabet,
                       scoped_flags)

SWEEP_DEADLINE_S = 2.0
# One screening budget shared by the sweeps of several call modes.
SHARED_SWEEP_DEADLINE_S = 4.0
FIRST_CHARS = 64
MAX_CHARS = 50_000
# A string of at most MAX_CHARS that costs this much CPU is heavy backtracking.
SCREEN_CPU_S = 0.1
# The parent's wall-clock kill per screening run, a safety net behind the CPU limit.
SCREEN_WALL_S = 2.0
# Growth at least this per doubling of the input, twice in a row, is super-linear.
SUPERLINEAR_RATIO = 3.0
# Growth this steep per doubling, or heavy already on a string this short, is exponential.
EXPONENTIAL_RATIO = 16.0
EXPONENTIAL_CHARS = 256
MAX_REPRESENTATIVES = 6
PAIRED_REPRESENTATIVES = 4
SEPARATORS = (" ", ",")
KILLERS = ("", "!", "\n")
MAX_ATTACKS = 120
PROOF_DEADLINE_S = 20.0
FOUND_BY_SWEEP = "found by the measured sweep, not by the analysis"
# How a report names a proven hang whose time grows only linearly (a pump of
# kind POLYNOMIAL with degree 1, which only the sweep produces): it is not
# backtracking blow-up but one large, fixed cost paid again at every start.
LINEAR_BUT_SLOW = "linear but slow: a large fixed cost at every start (re.search tries every start)"


@dataclass(frozen=True)
class Sweep:
    """What the sweep measured: how many attacks it timed, and the steepest
    one that grew super-linearly or turned heavy (as a pump, with its proof)."""

    attacks: int
    pump: Pump | None = None
    proof: Proof | None = None

    @property
    def note(self) -> str:
        if self.pump is None:
            return f"a measured sweep of {self.attacks} attacks found no growth beyond linear"
        return FOUND_BY_SWEEP


@dataclass(frozen=True)
class _Screened:
    """One attack's screening: its unit and killer, curve, and whether it turned heavy."""

    unit: str
    killer: str
    curve: tuple[tuple[int, float], ...]
    heavy: bool

    @property
    def ratios(self) -> list[float]:
        """Growth per doubling between consecutive runs above the noise floor."""
        points = [(chars, cost) for chars, cost in self.curve if cost >= NOISE_FLOOR_S]
        return [later[1] / earlier[1] for earlier, later in zip(points, points[1:])]

    @property
    def superlinear(self) -> bool:
        ratios = self.ratios
        return len(ratios) >= 2 and min(ratios[-2:]) >= SUPERLINEAR_RATIO

    def steepness(self) -> tuple:
        """Sort key, steepest first: heavy soonest, then the highest last ratio."""
        heavy_at = self.curve[-1][0] if self.heavy else math.inf
        return heavy_at, -(self.ratios[-1] if self.ratios else 0.0)


def sweep(pattern: str, flags: int, mode: str, budget_s: float = 1.0,
          deadline_s: float = SWEEP_DEADLINE_S) -> Sweep:
    """Time the generic attacks on re.<mode>(pattern); prove the steepest
    one that grew super-linearly or turned heavy, if any did."""
    started = time.monotonic()
    screened = []
    with ChildMatcher() as child:
        for unit, killer in attacks(pattern, flags):
            if time.monotonic() - started >= deadline_s:
                break
            screened.append(_screen(child, pattern, flags, mode, unit, killer,
                                    started + deadline_s))
    suspects = sorted((s for s in screened if s.heavy or s.superlinear),
                      key=lambda s: s.steepness())
    if not suspects:
        return Sweep(len(screened))
    pump = _pump_of(suspects[0])
    proof = prove(pattern, flags, mode, pump, budget_s=budget_s, cap_chars=MAX_CHARS,
                  deadline_s=PROOF_DEADLINE_S)
    if proof.proven or suspects[0].superlinear:
        return Sweep(len(screened), _with_measured_degree(pump, proof), proof)
    return Sweep(len(screened))   # heavy, but linear and under the budget at MAX_CHARS


def attacks(pattern: str, flags: int) -> list[tuple[str, str]]:
    """(unit, killer) pairs: every unit with every killer, at most MAX_ATTACKS."""
    found = [(unit, killer) for unit in _units(pattern, flags) for killer in KILLERS]
    return found[:MAX_ATTACKS]


def _units(pattern: str, flags: int) -> list[str]:
    """Each representative alone, with a separator after it, and in pairs."""
    representatives = _representatives(pattern, flags)
    units = list(representatives)
    units += [rep + separator for rep in representatives for separator in SEPARATORS]
    units += [a + b for a, b in permutations(representatives[:PAIRED_REPRESENTATIVES], 2)]
    return list(dict.fromkeys(units))


def _representatives(pattern: str, flags: int) -> list[str]:
    """One character per class the pattern tells apart: characters that every
    one-character node accepts or rejects alike behave alike in an attack."""
    tree = parse_tree(pattern, flags)
    nodes = list(dict.fromkeys(_character_nodes(tree.items, tree.flags)))
    by_signature: dict = {}
    for ch in sample_alphabet(tree):
        signature = tuple(accepts(op, av, node_flags, ch) for op, av, node_flags in nodes)
        by_signature.setdefault(signature, ch)
    return list(by_signature.values())[:MAX_REPRESENTATIVES]


def _character_nodes(items, flags: int):
    """Every one-character node of the tree, with the flags in force there."""
    for op, av in items:
        if op in SINGLE_CHARACTER_OPS:
            yield op, tuple(av) if op is C.IN else av, flags
        inner = scoped_flags(flags, av) if op is C.SUBPATTERN else flags
        for child in children(op, av):
            yield from _character_nodes(child, inner)


def _screen(child: ChildMatcher, pattern: str, flags: int, mode: str, unit: str, killer: str,
            deadline: float) -> _Screened:
    """One attack at lengths doubling from FIRST_CHARS to MAX_CHARS, in one
    batch; the batch stops at the first run past SCREEN_CPU_S."""
    texts = _attack_texts(unit, killer)
    runs = child.run(pattern, flags, mode, texts, SCREEN_WALL_S, stop_at_timeout=True,
                     deadline=deadline, cpu_limit_s=SCREEN_CPU_S)
    curve = tuple((len(text), run.cost) for text, run in zip(texts, runs)
                  if not (run.crashed or run.error))
    heavy = bool(runs) and runs[-1].timed_out and not runs[-1].crashed
    return _Screened(unit, killer, curve, heavy)


def _attack_texts(unit: str, killer: str) -> list[str]:
    texts, chars = [], FIRST_CHARS
    while chars <= MAX_CHARS:
        texts.append(unit * max(1, chars // len(unit)) + killer)
        chars *= 2
    return texts


def _with_measured_degree(pump: Pump, proof: Proof) -> Pump:
    """A polynomial pump's degree read again from the proof's longer curve,
    which the screening's short, CPU-capped runs can only estimate."""
    points = [(chars, seconds) for chars, seconds in proof.curve if seconds >= NOISE_FLOOR_S]
    if pump.kind != POLYNOMIAL or len({chars for chars, _ in points}) < 2:
        return pump
    degree = max(1, round(polynomial_degree(points[-FIT_POINTS:])))
    return replace(pump, degree=degree)


def _pump_of(attack: _Screened) -> Pump:
    """The attack as a pump, its kind and degree read from its measured growth."""
    ratios = attack.ratios
    steepest = max(ratios, default=0.0)
    # Heavy on a short string before any growth could be measured: only an
    # exponential blow-up gets there that fast.
    short_and_heavy = attack.heavy and not ratios and attack.curve[-1][0] <= EXPONENTIAL_CHARS
    where = f"measured sweep: {attack.unit!r} * n + {attack.killer!r}"
    if short_and_heavy or steepest >= EXPONENTIAL_RATIO:
        return Pump(EXPONENTIAL, None, "", attack.unit, attack.killer, where)
    degree = max(1, round(math.log2(steepest))) if steepest > 1 else 1
    return Pump(POLYNOMIAL, degree, "", attack.unit, attack.killer, where)
