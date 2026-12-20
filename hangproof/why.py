r"""Why a pump hangs, shown on the pattern: the distinct ways it reads the pump.

What it computes: for a pump the analysis found, readings of the pump string
in the automaton of nfa.py, each a list of the pattern positions that read
its characters (as spans of the pattern text) and of the loops whose next
round a character starts. See docs/DESIGN.md, "why.py: showing why a pump
hangs".

* Exponential: two different readings of the pump that both lead from its
  position back to it. The analysis found them as a cycle of the pair
  product (ambiguity.py); here they are spelled out on the pattern: in
  ^(a+)+$ the "a" after an "a" is read either inside the current round of
  (a+)+ (a+ goes round again) or as a new round of (a+)+. Each extra pump
  doubles the readings.
* Polynomial: one reading per loop of the chain, each loop reading the
  whole pump string on its own: the run can be split between the k loops.

Algorithm, in plain words: a depth-first search over the automaton reads the
pump one character at a time. At each step it may take any edge whose target
accepts the character, and an edge that two links of the construction made
(a loop's way back to its start and any other link, or two loops) counts as
two different choices, as do the two parses of one link through empty
alternatives. The first two complete readings that differ are kept. Only
what the automaton holds is shown; the search is capped at MAX_READING_STEPS
steps and gives no explanation rather than a guess when it runs out.
"""
from __future__ import annotations

from .model import EXPONENTIAL, POLYNOMIAL, Reading, Why
from .nfa import NFA

MAX_READING_STEPS = 20_000   # states the search may visit for one explanation


def explain(nfa: NFA, kind: str, degree: int | None, position: int, parts, pump: str) -> Why | None:
    """The explanation of a pump found at position (exponential) or along the
    chain whose loops are parts (polynomial, sets of positions); None when
    the search cannot show it."""
    if not pump:
        return None
    if kind == EXPONENTIAL:
        return _exponential(nfa, position, pump)
    if kind == POLYNOMIAL and parts:
        return _polynomial(nfa, parts, pump, degree)
    return None


def _exponential(nfa: NFA, position: int, pump: str) -> Why | None:
    readings = _readings(nfa, position, pump, None, 2)
    if len(readings) < 2:
        return None
    here = nfa.positions[position]
    name = here.loops[0] if here.loops else here.text
    loop = (here.loop_places[0] or name) if here.loops else None
    # the reading with fewer new rounds of the loop first: "inside one round or as a new round"
    readings.sort(key=lambda steps: sum(source == loop for _, source, _ in steps))
    first, second = (_reading(nfa, steps) for steps in readings)
    text = (f"{pump!r} can be read 2 ways by {name}: {_way(nfa, readings[0], readings[1], loop)}; "
            f"each extra {pump!r} doubles the ways")
    spans = (loop,) if isinstance(loop, tuple) else ()
    return Why(nfa.pattern_text, pump, spans, (first, second), text)


def _polynomial(nfa: NFA, parts, pump: str, degree: int | None) -> Why | None:
    readings, names, spans = [], [], []
    scan = False
    for members in parts:
        if nfa.search_scan in members:
            scan = True
            continue
        found = next((steps for x in sorted(members)
                      for steps in _readings(nfa, x, pump, members, 1)), None)
        if found is None:
            return None
        where = nfa.positions[found[-1][0]]
        names.append(where.loops[-1] if where.loops else where.text)
        readings.append(_reading(nfa, found))
        if where.loop_places and where.loop_places[-1]:
            spans.append(where.loop_places[-1])
    if not readings:
        return None
    takers = " and ".join(names)
    if scan and len(names) == 1:
        lead = (f"re.search tries every start in a run of {pump!r} * n, and from each start "
                f"{takers} reads the rest of the run")
    elif scan:
        lead = (f"re.search tries every start in a run of {pump!r} * n, and from each start "
                f"{len(names)} loops ({takers}) can share out the rest of the run")
    else:
        lead = f"a run of {pump!r} * n can be shared out between {len(names)} loops ({takers})"
    text = f"{lead}: about n^{degree or len(names) + scan} steps in all"
    return Why(nfa.pattern_text, pump, tuple(spans), tuple(readings), text)


def _readings(nfa: NFA, start: int, pump: str, within, wanted: int) -> list[list[tuple]]:
    """Up to wanted complete readings of pump from start back to start (staying
    inside within, when given): lists of (position, source, variant) steps,
    source being the loop the edge starts a round of, or None."""
    found: list[list[tuple]] = []
    stack = [(start, [])]
    steps = 0
    while stack and len(found) < wanted:
        steps += 1
        if steps > MAX_READING_STEPS:
            return []
        x, path = stack.pop()
        if len(path) == len(pump):
            if x == start:
                found.append(path)
            continue
        bit = nfa.bit(pump[len(path)])
        choices = []
        for y in nfa.edges[x]:
            if not nfa.positions[y].mask & bit or (within is not None and y not in within):
                continue
            sources = nfa.edge_sources.get((x, y)) or {None: 1}
            for source, count in sources.items():
                choices += [(y, source, variant) for variant in range(count)]
        # depth first, the plainest choice first: no new round, first variant
        choices.sort(key=lambda step: (step[1] is not None, str(step[1] or ""), step[2], step[0]),
                     reverse=True)
        stack += [(step[0], path + [step]) for step in choices]
    return found


def _reading(nfa: NFA, steps: list[tuple]) -> Reading:
    return Reading(tuple(nfa.positions[y].span for y, _, _ in steps),
                   tuple(source if isinstance(source, tuple) else None for _, source, _ in steps))


def _way(nfa: NFA, first: list[tuple], second: list[tuple], loop) -> str:
    """How the two readings differ, in words."""
    rounds = [sum(source == loop for _, source, _ in steps) for steps in (first, second)]
    if rounds[0] != rounds[1]:
        return f"{_rounds(rounds[0])} or {_rounds(rounds[1])}"
    letters = [_letters(nfa, steps) for steps in (first, second)]
    if letters[0] != letters[1]:
        return f"as {letters[0]} or as {letters[1]}"
    return "the same characters, by two different empty paths (an empty alternative)"


def _rounds(count: int) -> str:
    if count == 0:
        return "inside one round"
    return "as a new round" if count == 1 else f"as {count} new rounds"


def _letters(nfa: NFA, steps: list[tuple]) -> str:
    """The pattern text of the positions read, one after the other."""
    return "".join(nfa.pattern_text[span[0]:span[1]] if (span := nfa.positions[y].span) else "?"
                   for y, _, _ in steps)
