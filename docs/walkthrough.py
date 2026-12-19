"""Print every intermediate value of two real analyses, for docs/WALKTHROUGH.md.

    python3 docs/walkthrough.py

Nothing here is a model of hangproof: each step calls the function the tool
itself calls and prints what it returns. Underscored names are internals,
used so that the steps between the public calls can be seen.
"""
import sys
from functools import reduce
from pathlib import Path

from re import _parser

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from hangproof import ambiguity, fix, nfa, prove, syntax  # noqa: E402
from hangproof.budget import Budget  # noqa: E402
from hangproof.paths import Paths  # noqa: E402

EXAMPLES = [(r"^(\w+\s?)*$", "fullmatch"), (r"\s+$", "search")]


class TracingFinder(ambiguity._PumpFinder):
    """The real pump search, keeping what its EDA and IDA steps found."""

    def __init__(self, *args):
        super().__init__(*args)
        self.cycles, self.links = [], []

    def _eda_cycle(self, graph, members):
        cycle = super()._eda_cycle(graph, members)
        if cycle is not None:
            self.cycles.append((sorted(members), cycle))
        return cycle

    def _links(self, view, loops, pairs):
        links = super()._links(view, loops, pairs)
        self.links.append((view, loops, links))
        return links


def heading(text):
    print(f"\n=== {text}")


def show_parse(pattern):
    heading("re._parser.parse(pattern).dump()   (CPython's own parse tree)")
    _parser.parse(pattern, 0).dump()
    parsed = syntax.parse(pattern, 0)
    heading("syntax.render(syntax.parse(pattern).root)")
    print(syntax.render(parsed.root))
    return parsed


def show_automaton(automaton):
    heading("nfa.build: positions, edges (target x parse count [assertions]), final")
    for x, position in enumerate(automaton.positions):
        edges = []
        for y, by_scope in automaton.edges[x].items():
            paths = reduce(Paths.plus, by_scope.values())
            gates = "".join(f" [{gate}]" for gate in sorted(map(str, paths.gates)))
            edges.append(f"{y}x{paths.count}{gates}")
        final = automaton.final.get(x)
        ends = "" if final is None else "  final" + ("" if final.free else " (behind an assertion)")
        name = "start" if x == nfa.START else position.text
        loop = position.loops[-1] if position.loops else "-"
        print(f"  {x}: {name:8} loop {loop:30} -> {', '.join(edges) or '-'}{ends}")


def show_search(finder):
    heading("ambiguity._PumpFinder._eda_cycle: cycles with two ways round")
    for members, (position, letters) in finder.cycles:
        print(f"  pair states {members} -> pumps from position {position}, "
              f"word {finder.attacks.spell(letters)!r}")
    heading("ambiguity._PumpFinder._links: loops and the words that link them")
    for _, loops, links in finder.links:
        print("  loops:", [sorted(loop) for loop in loops])
        for (i, j), letters in links.items():
            print(f"  loop {sorted(loops[i])} -> loop {sorted(loops[j])}: "
                  f"word {finder.attacks.spell(letters)!r}")


def show_checks(finder, pump):
    attacks, view = finder.attacks, finder.attacks.top_view
    position = finder.cycles[0][1][0] if finder.cycles else finder.automaton.search_scan
    heading("attacks.AttackBuilder._failing_attack: prefix and suffix that make re fail")
    print(" ", attacks._failing_attack(view, position, pump.prefix, pump.pump))
    heading("attacks.AttackBuilder._work: runs of the automaton, n = 32 and n = 64 pumps")
    for n in (32, 64):
        total, succeeded, _ = attacks._work(view, position, pump.prefix,
                                            pump.prefix + pump.pump * n)
        print(f"  n={n}: {total} runs in all, {succeeded} succeed")


def walk(pattern, mode):
    print(f"\n\n######## {pattern!r} under re.{mode}")
    parsed = show_parse(pattern)
    budget = Budget(ambiguity.DEFAULT_WORK_LIMIT, ambiguity.TIME_SAFETY_NET_S)
    automaton = nfa.build(parsed, mode == "search", budget)
    show_automaton(automaton)
    finder = TracingFinder(automaton, mode, budget)
    finder.run()
    show_search(finder)
    pump = finder.found()[0]
    heading("ambiguity.analyse: the steepest pump")
    print(" ", pump)
    show_checks(finder, pump)
    heading("prove.prove: re timed in a child process, attack growing until it takes 1 s")
    proof = prove.prove(pattern, 0, mode, pump, budget_s=1.0)
    for chars, seconds in proof.curve:
        print(f"  {chars:>7} chars  {seconds:8.4f} s")
    print(f"  proven={proof.proven}  growth={proof.growth}")
    heading("fix.suggest: rewrites tried in order, first verified one kept")
    found = fix.suggest(pattern, 0, mode, [pump])
    if found is None:
        print("  no rewrite")
        return
    print(f"  pattern  {found.pattern!r}\n  how      {found.how}")
    print(f"  agreed on {found.agreed} strings, disagreed on {found.disagreed}; "
          f"attack now {found.attack_seconds_after:.4f} s; residual: {found.residual}")


if __name__ == "__main__":
    for example in EXAMPLES:
        walk(*example)
