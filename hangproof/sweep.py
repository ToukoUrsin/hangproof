"""A measured safety net for a SAFE verdict: generic attacks, timed in CPython's re.
See docs/DESIGN.md, "sweep.py: a measured check before SAFE".

The analysis can miss a pump (every static method has blind spots), and a
SAFE verdict is otherwise never measured. Before SAFE stands, this module
times a fixed family of generic attacks in the same CPU-limited child the
prover uses: a lead, a unit repeated, then a character that makes the match
fail. Units are built from one character of each class the pattern tells
apart (from the engine's alphabet): each alone, each pair, each word
character joined by each separator class; and a lead character a match can
start with goes before a run of another character or of a pair.

Every attack is first timed on short texts (up to EARLY_CHARS); longer
texts, up to the README's 100,000 characters, only for the attacks whose
curve so far is not clearly cheap, steepest first, so the screening stays
within a few seconds of CPU (a CpuAllowance, so a busy machine runs the same
attacks). An attack that turns heavy (a string costing SCREEN_CPU_S of CPU)
or grows at least x3 per doubling twice in a row is handed to the prover; a
measured run past the budget makes it a proven hang. It also runs before an
unproven finding settles on CAN_HANG. The procedure is the project's own; it
is a dynamic check that complements the static analysis, with no outside
reference.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, replace
from itertools import permutations
from re import _constants as C

from .firstchars import FirstSets
from .model import EXPONENTIAL, POLYNOMIAL, Proof, Pump
from .prove import (CAP_CHARS, FIT_POINTS, NOISE_FLOOR_S, ChildMatcher, CpuAllowance,
                    polynomial_degree, prove)
from .sre_tree import (SINGLE_CHARACTER_OPS, accepts, children, parse_tree, sample_alphabet,
                       scoped_flags)

# The screening's allowance in CPU seconds (prove.CpuAllowance: its child's re
# calls plus its own work, with a wall-clock backstop several times longer),
# so that a busy machine runs the same attacks as a quiet one.
SWEEP_DEADLINE_S = 3.0
# One screening allowance shared by the sweeps of several call modes.
SHARED_SWEEP_DEADLINE_S = 4.0
# The README's hang: a second of CPU on an input of at most 100,000 characters.
HANG_S = 1.0
MAX_CHARS = CAP_CHARS
FIRST_CHARS = 64
# Every attack is timed on texts up to this length before any is timed on longer ones.
EARLY_CHARS = 2_048
# Longer texts than this are timed only for a curve that projects past half
# the budget at MAX_CHARS: below that, the last doubling cannot reach the budget.
CHEAP_CHARS = 50_000
# The growth assumed for a curve whose runs were all too fast to measure a
# rate: quadratic, the commonest polynomial hang.
ASSUMED_DEGREE = 2
# A string of at most MAX_CHARS that costs this much CPU is heavy backtracking.
SCREEN_CPU_S = 0.1
# The parent's wall-clock kill per screening run, a safety net behind the CPU limit.
SCREEN_WALL_S = 2.0
# Growth at least this per doubling of the input, twice in a row, is super-linear.
SUPERLINEAR_RATIO = 3.0
# A last doubling past this, short of super-linear, is close enough that
# timing could decide it either way: such an attack is measured again by the
# prover on longer runs (up to MAX_CHARS) before SAFE stands, so the verdict
# does not hang on one short run ((?<!\b).*\b.*! read SAFE 8 times in 24).
NEAR_SUPERLINEAR_RATIO = 2.6
# Growth this steep per doubling, or heavy already on a string this short, is exponential.
EXPONENTIAL_RATIO = 16.0
EXPONENTIAL_CHARS = 256
MAX_REPRESENTATIVES = 6
# Characters that commonly separate words; one of each class the pattern
# tells apart is joined to every word character.
SEPARATORS = (",", "-", ":", ".", " ", "\n")
KILLERS = ("", "!", "\n")
MAX_ATTACKS = 800
PROOF_DEADLINE_S = 20.0
FOUND_BY_SWEEP = "found by the measured sweep, not by the analysis"
# How a report names a proven hang whose time grows only linearly (a pump of
# kind POLYNOMIAL with degree 1, which only the sweep produces): it is not
# backtracking blow-up but one large, fixed cost paid again at every start.
LINEAR_BUT_SLOW = "linear but slow: a large fixed cost at every start (re.search tries every start)"


def _doubling_lengths() -> tuple[int, ...]:
    lengths, chars = [], FIRST_CHARS
    while chars < MAX_CHARS:
        lengths.append(chars)
        chars *= 2
    return (*lengths, MAX_CHARS)


LENGTHS = _doubling_lengths()
# The lengths of each screening stage: every attack, then the costly ones, then past CHEAP_CHARS.
STAGES = (tuple(chars for chars in LENGTHS if chars <= EARLY_CHARS),
          tuple(chars for chars in LENGTHS if EARLY_CHARS < chars <= CHEAP_CHARS),
          tuple(chars for chars in LENGTHS if chars > CHEAP_CHARS))


@dataclass(frozen=True)
class Sweep:
    """What the sweep measured: how many attacks it timed, and the steepest
    one that grew super-linearly or turned heavy (as a pump, with its proof)."""

    attacks: int
    pump: Pump | None = None
    proof: Proof | None = None
    # False when the CPU allowance ran out before every attack was screened:
    # then the sweep confirms nothing, and SAFE may not stand on it (api.py)
    finished: bool = True

    @property
    def note(self) -> str:
        if self.pump is None and not self.finished:
            return (f"the measured sweep did not finish: {self.attacks} attacks were timed "
                    f"before its CPU allowance ran out")
        if self.pump is None and not self.attacks:
            # never claim a measurement that ran nothing
            return "no measured sweep ran (no generic attack was timed): this rests on the analysis"
        if self.pump is None:
            return f"a measured sweep of {self.attacks} attacks found no growth beyond linear"
        return FOUND_BY_SWEEP


@dataclass(frozen=True)
class Attack:
    """lead + unit * n + killer, the killer being what makes the match fail."""

    lead: str
    unit: str
    killer: str

    def text(self, chars: int) -> str:
        """The attack at about chars characters, with at least one unit."""
        count = max(1, (chars - len(self.lead)) // len(self.unit))
        return self.lead + self.unit * count + self.killer

    @property
    def where(self) -> str:
        lead = f"{self.lead!r} + " if self.lead else ""
        return f"measured sweep: {lead}{self.unit!r} * n + {self.killer!r}"


@dataclass(frozen=True)
class _Screened:
    """One attack's screening so far: its curve, and whether it turned heavy."""

    attack: Attack
    curve: tuple[tuple[int, float], ...] = ()
    heavy: bool = False

    @property
    def ratios(self) -> list[float]:
        """Growth per doubling between consecutive runs above the noise floor
        (the last step, to MAX_CHARS, is not a doubling, so each step's growth
        is scaled to one)."""
        points = [(chars, cost) for chars, cost in self.curve if cost >= NOISE_FLOOR_S]
        return [(later[1] / earlier[1]) ** (math.log(2) / math.log(later[0] / earlier[0]))
                for earlier, later in zip(points, points[1:])]

    @property
    def superlinear(self) -> bool:
        ratios = self.ratios
        return len(ratios) >= 2 and min(ratios[-2:]) >= SUPERLINEAR_RATIO

    @property
    def near_superlinear(self) -> bool:
        ratios = self.ratios
        return bool(ratios) and ratios[-1] >= NEAR_SUPERLINEAR_RATIO

    def projected(self) -> float:
        """The time the curve so far projects at MAX_CHARS: its last cost,
        grown at its last measured rate (at least linear), or at
        ASSUMED_DEGREE when no rate could be measured. Nothing measured
        projects nothing: a run that died or made re raise cannot vouch for
        a hang."""
        if not self.curve:
            return 0.0
        chars, cost = self.curve[-1]
        ratios = self.ratios
        degree = max(1.0, math.log2(ratios[-1])) if ratios else ASSUMED_DEGREE
        return cost * (MAX_CHARS / chars) ** degree

    def steepness(self) -> tuple:
        """Sort key, steepest first: heavy soonest, then the highest last ratio."""
        heavy_at = self.curve[-1][0] if self.heavy else math.inf
        return heavy_at, -(self.ratios[-1] if self.ratios else 0.0)


@dataclass(frozen=True)
class Screening:
    """The generic attacks timed on one pattern, and the steepest of those
    that grew super-linearly or turned heavy (None if none did)."""

    attacks: int
    suspect: _Screened | None
    # the steepest attack close to super-linear, measured again before SAFE stands
    near: _Screened | None = None

    @property
    def pump(self) -> Pump | None:
        return None if self.suspect is None else _pump_of(self.suspect)


def sweep(pattern: str, flags: int, mode: str, budget_s: float = HANG_S,
          deadline_s: float = SWEEP_DEADLINE_S, clock: CpuAllowance | None = None) -> Sweep:
    """Time the generic attacks on re.<mode>(pattern); prove the steepest
    one that grew super-linearly or turned heavy, if any did. The screening
    stops when its CPU allowance is used up: deadline_s, or clock when one
    is shared with other sweeps."""
    clock = clock or CpuAllowance(deadline_s)
    with ChildMatcher() as child:
        def run_batch(texts):
            runs = child.run(pattern, flags, mode, texts, timeout_s=SCREEN_WALL_S,
                             stop_at_timeout=True, deadline=clock.wall_end,
                             cpu_limit_s=SCREEN_CPU_S)
            clock.spend(runs)
            return runs

        screening = screen(pattern, flags, run_batch, budget_s, in_time=clock.in_time)
        # an allowance used up by the end may have cut a stage short
        finished = clock.in_time()
    if screening.suspect is None and screening.near is not None:
        # close to super-linear on short runs: the prover's longer runs decide
        pump = _pump_of(screening.near)
        proof = prove(pattern, flags, mode, pump, budget_s=budget_s, cap_chars=MAX_CHARS,
                      deadline_s=PROOF_DEADLINE_S)
        if proof.proven or grew_superlinearly(proof):
            return Sweep(screening.attacks, _with_measured_degree(pump, proof), proof)
    if screening.suspect is None:
        return Sweep(screening.attacks, finished=finished)
    pump = screening.pump
    proof = prove(pattern, flags, mode, pump, budget_s=budget_s, cap_chars=MAX_CHARS,
                  deadline_s=PROOF_DEADLINE_S)
    if proof.proven or screening.suspect.superlinear or grew_superlinearly(proof):
        return Sweep(screening.attacks, _with_measured_degree(pump, proof), proof)
    return Sweep(screening.attacks)   # heavy, but linear and under the budget at MAX_CHARS


def grew_superlinearly(proof: Proof) -> bool:
    """Whether the proof's last doubling grew at least SUPERLINEAR_RATIO.

    The screening stops an attack at SCREEN_CPU_S, which can be before a
    quadratic term outgrows the linear one (fuzz case 356: x3.7 only from
    50,000 to 100,000 characters); the proof's runs go on to MAX_CHARS.
    Its runs are long, so one doubling is not noise the way a short
    screening run is.
    """
    points = sorted((chars, seconds) for chars, seconds in proof.curve if seconds >= NOISE_FLOOR_S)
    if not points:
        return False
    longer, later = points[-1]
    # The bisection's runs lie close together, where noise would pass for growth.
    halves = [(chars, seconds) for chars, seconds in points if chars * 2 <= longer]
    if not halves:
        return False
    shorter, earlier = halves[-1]
    return (later / earlier) ** (math.log(2) / math.log(longer / shorter)) >= SUPERLINEAR_RATIO


def screen(pattern: str, flags: int, run_batch, budget_s: float = HANG_S,
           in_time=lambda: True) -> Screening:
    """Every generic attack timed on short texts, then stage by stage on
    longer ones while it is not clearly cheap, as long as in_time() holds.

    run_batch(texts) runs one batch of growing texts in a child process with
    a CPU limit of SCREEN_CPU_S per call, stopping at the first timeout, and
    returns its MatchRuns; it is passed in so that the fix verifier can count
    the runs as its own work.
    """
    screened = []
    for attack in attacks(pattern, flags):
        if not in_time():
            break
        screened.append(_extended(_Screened(attack), run_batch, STAGES[0]))
        if screened[-1].heavy:
            # SCREEN_CPU_S on at most EARLY_CHARS is far past a second at
            # MAX_CHARS even if linear: steep enough to hand to the prover.
            break
    else:
        for lengths in STAGES[1:]:
            screened = _next_stage(screened, run_batch, lengths, budget_s, in_time)
    suspects = sorted((s for s in screened if s.heavy or s.superlinear),
                      key=lambda s: s.steepness())
    near = sorted((s for s in screened if s.near_superlinear), key=lambda s: s.steepness())
    return Screening(len(screened), suspects[0] if suspects else None,
                     near[0] if near else None)


def _next_stage(screened: list[_Screened], run_batch, lengths: tuple[int, ...], budget_s: float,
                in_time) -> list[_Screened]:
    """screened, with lengths timed on every attack that is not heavy yet and
    not clearly cheap (projected past half of budget_s at MAX_CHARS), the
    steepest projection first so that a deadline cuts off the cheapest."""
    extended = list(screened)
    for index in sorted(range(len(screened)), key=lambda i: -screened[i].projected()):
        if not in_time() or screened[index].projected() <= budget_s / 2:
            break
        if not screened[index].heavy:
            extended[index] = _extended(screened[index], run_batch, lengths)
    return extended


def _extended(screened: _Screened, run_batch, lengths: tuple[int, ...]) -> _Screened:
    """screened with one batch more, at lengths; the batch stops at the first
    run past SCREEN_CPU_S."""
    texts = [screened.attack.text(chars) for chars in lengths]
    runs = run_batch(texts)
    curve = tuple((len(text), run.cost) for text, run in zip(texts, runs)
                  if not (run.crashed or run.error))
    heavy = bool(runs) and runs[-1].timed_out and not runs[-1].crashed
    return replace(screened, curve=screened.curve + curve, heavy=heavy)


def attacks(pattern: str, flags: int) -> list[Attack]:
    """Every shape with every killer, at most MAX_ATTACKS. The shapes: a run
    of one character; a word character joined by a separator; a pair of
    characters; a lead character before a run of another, or of a pair."""
    tree = parse_tree(pattern, flags)
    nodes = list(dict.fromkeys(_character_nodes(tree.items, tree.flags)))
    # With an anchor or a lookaround, a newline and a word character differ
    # even where every node reads them alike: '.*\b.*\n' hangs on " a" * n
    seen_by_assertions = _has_assertion(tree.items)
    representatives = _one_per_class(sample_alphabet(tree), nodes,
                                     seen_by_assertions)[:MAX_REPRESENTATIVES]
    separators = _one_per_class(SEPARATORS, nodes, seen_by_assertions)
    words = [ch for ch in representatives if ch.isalnum() or ch == "_"]
    pairs = [first + second for first, second in permutations(representatives, 2)]
    starters = _starters(tree, representatives)
    shapes = [("", ch) for ch in representatives]
    shapes += [("", word + separator) for word in words for separator in separators]
    shapes += [("", pair) for pair in pairs]
    shapes += [(lead, run) for lead in starters or representatives
               for run in representatives if run != lead]
    # Six leads before thirty pairs would be most of the attacks; a pair run
    # is led only by characters known to start a match.
    shapes += [(lead, pair) for lead in starters or () for pair in pairs]
    found = [Attack(lead, unit, killer) for lead, unit in dict.fromkeys(shapes)
             for killer in KILLERS]
    return found[:MAX_ATTACKS]


def _starters(tree, representatives: list[str]) -> list[str] | None:
    """The representatives a match can start with: behind any other lead
    the attempt at that start fails at once (fuzz case 4494 needs its c
    before "ab" * n). None when that depends on more than one character
    (an anchor such as \\b decides) or the pattern can match empty."""
    first, nullable = FirstSets(tree).sequence(tree.items, tree.flags)
    if first is None or nullable:
        return None
    return [ch for ch in representatives if ch in first]


def _one_per_class(chars, nodes, seen_by_assertions: bool = False) -> list[str]:
    r"""The first of chars for each class the pattern tells apart: characters
    that every one-character node accepts or rejects alike behave alike in
    an attack, unless an assertion tells them apart (a newline for ^ and $,
    a word character for \b)."""
    by_signature: dict = {}
    for ch in chars:
        signature = tuple(accepts(op, av, node_flags, ch) for op, av, node_flags in nodes)
        if seen_by_assertions:
            signature += (ch == "\n", ch.isalnum() or ch == "_")
        by_signature.setdefault(signature, ch)
    return list(by_signature.values())


def _has_assertion(items) -> bool:
    """Whether the tree holds an anchor, a word boundary or a lookaround."""
    for op, av in items:
        if op in (C.AT, C.ASSERT, C.ASSERT_NOT):
            return True
        if any(_has_assertion(child) for child in children(op, av)):
            return True
    return False


def _character_nodes(items, flags: int):
    """Every one-character node of the tree, with the flags in force there."""
    for op, av in items:
        if op in SINGLE_CHARACTER_OPS:
            yield op, tuple(av) if op is C.IN else av, flags
        inner = scoped_flags(flags, av) if op is C.SUBPATTERN else flags
        for child in children(op, av):
            yield from _character_nodes(child, inner)


def _with_measured_degree(pump: Pump, proof: Proof) -> Pump:
    """A polynomial pump's degree read again from the proof's longer curve,
    which the screening's short, CPU-capped runs can only estimate."""
    points = [(chars, seconds) for chars, seconds in proof.curve if seconds >= NOISE_FLOOR_S]
    if pump.kind != POLYNOMIAL or len({chars for chars, _ in points}) < 2:
        return pump
    degree = max(1, round(polynomial_degree(points[-FIT_POINTS:])))
    return replace(pump, degree=degree)


def _pump_of(screened: _Screened) -> Pump:
    """The attack as a pump, its kind and degree read from its measured growth."""
    attack, ratios = screened.attack, screened.ratios
    steepest = max(ratios, default=0.0)
    # Heavy on a short string before any growth could be measured: only an
    # exponential blow-up gets there that fast.
    short_and_heavy = (screened.heavy and not ratios
                       and screened.curve[-1][0] <= EXPONENTIAL_CHARS)
    if short_and_heavy or steepest >= EXPONENTIAL_RATIO:
        return Pump(EXPONENTIAL, None, attack.lead, attack.unit, attack.killer, attack.where)
    degree = max(1, round(math.log2(steepest))) if steepest > 1 else 1
    return Pump(POLYNOMIAL, degree, attack.lead, attack.unit, attack.killer, attack.where)
