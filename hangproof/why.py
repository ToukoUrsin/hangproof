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
# Readings of an exponential pump counted for "at least N ways": past this
# many the text says counting stopped.
MAX_COUNTED_READINGS = 8
SHOWN_CHARS = 30             # longest pump, loop or pattern text quoted in the one line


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
    readings = _readings(nfa, position, pump, None, MAX_COUNTED_READINGS)
    if len(readings) < 2:
        # Two readings may end on two positions that go on alike (in (x|a|a)*
        # the two a's): they part on the pump and meet again after it.
        readings = _readings(nfa, position, pump, None, MAX_COUNTED_READINGS, _alike(nfa, position))
    if len(readings) < 2:
        return None
    here = nfa.positions[position]
    name = here.loops[0] if here.loops else here.text
    loop = (here.loop_places[0] or name) if here.loops else None
    # the two shown: the one with fewest new rounds of the loop first, then the
    # first that differs from it ("inside one round or as a new round")
    readings.sort(key=lambda steps: sum(source == loop for _, source, _ in steps))
    shown = readings[:2]
    ways = len(readings)
    count = f"at least {ways}" + ("" if ways < MAX_COUNTED_READINGS else " (counting stopped there)")
    text = (f"{_quoted(pump)} can be read {count} ways by {_short(name)}: "
            f"{_way(nfa, pump, shown[0], shown[1], loop)}; each extra {_quoted(pump)} "
            f"multiplies the ways by at least {ways}")
    spans = (loop,) if isinstance(loop, tuple) else ()
    return _why(nfa, pump, spans, tuple(_reading(nfa, steps) for steps in shown), text)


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
        # the loop whose way back the reading takes, the outermost if several:
        # in \b(\w+\s+)*\w+\. the run "\n_" goes round (\w+\s+)*, not \w+
        places = [source for _, source, _ in found if isinstance(source, tuple)]
        if places:
            place = max(places, key=lambda span: span[1] - span[0])
            names.append((nfa.pattern_text[place[0]:place[1]], place[0] + 1))
            spans.append(place)
        else:
            where = nfa.positions[found[-1][0]]
            names.append((where.loops[-1] if where.loops else where.text, None))
        readings.append(_reading(nfa, found))
    if not readings:
        return None
    # a loop written like another one ((\d+\.)*\d+x has two \d+) is told apart by its column
    takers = " and ".join(_short(name) + (f" at column {column}" if column and
                                          nfa.pattern_text.count(name) > 1 else "")
                          for name, column in names)
    run = _quoted(pump)
    if scan and len(names) == 1:
        lead = (f"re.search tries every start in a run of {run} * n, and from each start "
                f"{takers} reads the rest of the run")
    elif scan:
        lead = (f"re.search tries every start in a run of {run} * n, and from each start "
                f"{len(names)} loops ({takers}) can share out the rest of the run")
    else:
        lead = f"a run of {run} * n can be shared out between {len(names)} loops ({takers})"
    text = f"{lead}: about n^{degree or len(names) + scan} steps in all"
    return _why(nfa, pump, tuple(spans), tuple(readings), text)


def _why(nfa: NFA, pump: str, spans, readings, text: str) -> Why:
    """The Why, saying so when the spans are in CPython's reading of the
    pattern rather than in the pattern as written ((a|a)* is shown as
    (a(?:|))*), and naming the flags, which decide what reads what."""
    as_parsed = bool(nfa.source) and nfa.source != nfa.pattern_text
    flags = [name for name, bit in _FLAG_NAMES if nfa.flags & bit]
    with_flags = f"with re.{' | re.'.join(flags)}" if flags else ""
    if as_parsed:
        with_flags = f", {with_flags}" if with_flags else ""
        text += f" (in the pattern as CPython parses it{with_flags}: {_short(nfa.pattern_text)})"
    elif with_flags:
        # given apart (--flags i), they still decide what reads what (k and the Kelvin sign)
        text += f" ({with_flags})"
    return Why(nfa.pattern_text, pump, spans, readings, text, as_parsed)


_FLAG_NAMES = (("IGNORECASE", 2), ("LOCALE", 4), ("MULTILINE", 8), ("DOTALL", 16),
               ("VERBOSE", 64), ("ASCII", 256))


def _alike(nfa: NFA, position: int) -> frozenset[int]:
    """Positions with the same next positions as position and the same say on
    whether the match may end there: after them, the readings go on alike."""
    return frozenset(x for x in range(len(nfa.positions))
                     if nfa.edges[x].keys() == nfa.edges[position].keys()
                     and (x in nfa.final) == (position in nfa.final))


def _readings(nfa: NFA, start: int, pump: str, within, wanted: int,
              ends: frozenset[int] | None = None) -> list[list[tuple]]:
    """Up to wanted complete readings of pump from start back to start (or to
    any of ends, when given), staying inside within when given: lists of
    (position, source, variant) steps, source being the loop the edge starts
    a round of, or None."""
    found: list[list[tuple]] = []
    stack = [(start, [])]
    steps = 0
    while stack and len(found) < wanted:
        steps += 1
        if steps > MAX_READING_STEPS:
            break
        x, path = stack.pop()
        if len(path) == len(pump):
            if x == start or (ends is not None and x in ends):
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


def _way(nfa: NFA, pump: str, first: list[tuple], second: list[tuple], loop) -> str:
    """How two readings differ, in words: in how many new rounds of the loop,
    in the parts of the pattern that read the characters, in where the rounds
    split, or else at the first character where they part."""
    rounds = [sum(source == loop for _, source, _ in steps) for steps in (first, second)]
    if rounds[0] != rounds[1]:
        return f"{_rounds(rounds[0])} or {_rounds(rounds[1])}"
    letters = [_letters(nfa, pump, steps) for steps in (first, second)]
    if letters[0] != letters[1]:
        return f"as {_short(letters[0])} or as {_short(letters[1])}"
    splits = [_split(pump, steps, loop) for steps in (first, second)]
    if splits[0] != splits[1]:
        return f"split into rounds as {_short(splits[0])} or as {_short(splits[1])} (| starts a round)"
    index = next(i for i, (a, b) in enumerate(zip(first, second)) if a != b)
    a, b = first[index], second[index]
    at = f"its {_ordinal(index + 1)} character, {pump[index]!r},"
    if a[:2] == b[:2]:
        return (f"{at} is reached in two ways that differ only in what reads nothing "
                f"(a repeated alternative, an empty alternative or a skipped part)")
    described = [_step(nfa, a), _step(nfa, b)]
    if described[0] == described[1]:
        # both start a round of the same loop, by different parts of it: name them
        described = [_step(nfa, a, by_place=True), _step(nfa, b, by_place=True)]
    return f"{at} {described[0]} or {described[1]}"


def _step(nfa: NFA, step: tuple, by_place: bool = False) -> str:
    position, source, _ = step
    span = nfa.positions[position].span
    if by_place and span is not None:
        read = f"is read by the {_short(nfa.pattern_text[span[0]:span[1]])} at column {span[0] + 1}"
        return read + (", starting a new round" if source else "")
    if isinstance(source, tuple):
        return f"starts a new round of {_short(nfa.pattern_text[source[0]:source[1]])}"
    if isinstance(source, str):
        return f"starts a new round of {_short(source)}"
    if span is None:
        return f"is read by {_short(nfa.positions[position].text)} in the same round"
    return f"is read by the {_short(nfa.pattern_text[span[0]:span[1]])} at column {span[0] + 1}"


def _split(pump: str, steps: list[tuple], loop) -> str:
    """The pump's characters with | where a round of the loop starts."""
    return "".join(("|" if source == loop and index else "") + _visible(pump[index])
                   for index, (_, source, _) in enumerate(steps))


def _visible(ch: str) -> str:
    """One character as a reader can see it: a space as ␣, others escaped."""
    return "\u2423" if ch == " " else repr(ch)[1:-1]


def _rounds(count: int) -> str:
    if count == 0:
        return "inside one round"
    return "as a new round" if count == 1 else f"as {count} new rounds"


def _letters(nfa: NFA, pump: str, steps: list[tuple]) -> str:
    """The pattern text of the positions read, one after the other; the pump's
    own character where a position has no single place in the pattern."""
    return "".join(nfa.pattern_text[span[0]:span[1]] if (span := nfa.positions[y].span)
                   else pump[index] for index, (y, _, _) in enumerate(steps))


def _ordinal(number: int) -> str:
    suffix = "th" if 10 <= number % 100 <= 20 else {1: "st", 2: "nd", 3: "rd"}.get(number % 10, "th")
    return f"{number}{suffix}"


def _quoted(pump: str, limit: int = SHOWN_CHARS) -> str:
    """The pump as a Python literal, cut to limit characters of the pump with
    the pump's own length said."""
    if len(pump) <= limit:
        return repr(pump)
    return f"{pump[:limit - 1]!r}… ({len(pump):,} characters)"


def _short(text: str, limit: int = SHOWN_CHARS) -> str:
    """text, cut to limit characters with its full length said, for one line."""
    if len(text) <= limit:
        return text
    return f"{text[:limit - 1]}… ({len(text):,} characters)"
