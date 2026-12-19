"""Suggest a rewrite that cannot hang, and check that it means the same.

A rewrite is only offered with evidence. The attack string must now run in
under 10 ms (timed in a child process, like the proof), and the old and new
patterns must give the same answer (match or not, the span, and every group's
span when the groups are unchanged) on thousands of generated strings. A
candidate that is fast but disagrees is still returned, with verified False
and the first counterexample in its how, so a report can say why no safe
rewrite was found.

Rewrites are tried from the most to the least certain. Possessive repeats,
collapsing redundancy and guarding where re.search starts preserve meaning by
construction (each says why next to its code), alone or combined. An atomic
group does not in general, so it comes last and rests on the differential
test alone.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, replace
from functools import partial
from re import _constants as C

from .generate import (REPEATS, SINGLE_CHARACTER_OPS, Tree, accepts, alphabet, children,
                       parse_tree, sample, scoped_flags)
from .model import Fix, Pump
from .prove import MODES, ChildMatcher, MatchRun

FAST_S = 0.010
# The attack length used when the caller does not pass the length that hung:
# long enough that a rewrite which is merely quadratic instead of exponential
# (5,000 squared steps) still misses the 10 ms bar.
DEFAULT_ATTACK_CHARS = 5_000
ATTACK_TIMEOUT_S = 0.5
# The fastest of a few runs: the minimum is the run least disturbed by
# whatever else the machine was doing.
ATTACK_REPEATS = 3
SAMPLE_TIMEOUT_S = 0.5
# Besides the strings shaped by the original pattern, one in this many comes
# from the rewrite's own tree, to catch strings only the rewrite matches.
OWN_SAMPLES_SHARE = 5


@dataclass(frozen=True)
class Rewrite:
    """A changed parse tree and a one-line account of what changed."""

    items: list
    how: str


def suggest(pattern: str, flags: int, mode: str, pumps, samples: int = 5000, seed: int = 0,
            attack_chars: int = DEFAULT_ATTACK_CHARS) -> Fix | None:
    """Find a rewrite of pattern that defuses every pump and means the same.

    attack_chars is the attack length the rewrite must survive in under
    FAST_S; pass the length at which the proof hung. Returns the first
    verified rewrite; otherwise the fast candidate with the fewest
    disagreements (verified False, counterexample in how); None when no
    candidate even defuses the attacks.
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
    best = None
    with ChildMatcher() as child:
        verifier = _Verifier(pattern, flags, mode, pumps, samples, seed, attack_chars, child)
        for rewrite in _candidates(tree, mode):
            candidate = write_pattern(rewrite.items, tree)
            if candidate in tried:
                continue
            tried.add(candidate)
            fix = verifier.check(candidate, rewrite.how)
            if fix is None:
                continue
            if fix.verified:
                return fix
            if best is None or fix.disagreed < best.disagreed:
                best = fix
    return best


def _candidates(tree: Tree, mode: str):
    exact = (possessive_rewrite(tree), collapse_rewrite(tree),
             search_start_rewrite(tree, mode), combined_rewrite(tree, mode))
    yield from (rewrite for rewrite in exact if rewrite is not None)
    yield from atomic_rewrites(tree)


# --- (1) possessive repeats -------------------------------------------------

def possessive_rewrite(tree: Tree) -> Rewrite | None:
    """X{m,n} -> X{m,n}+ where X is one character class and nothing that can
    come after the repeat starts with a character X matches.

    Why meaning is kept: backtracking into the repeat hands back characters X
    matched. For the rest of the pattern to succeed at one of those positions
    it must accept that character first, since an empty rest would already
    have succeeded at the furthest position (or, under fullmatch, fails at
    every position before the end). With the two sets disjoint, every position
    the possessive form skips would have failed anyway. Rests that look at
    more than the next character (lookarounds, \\b, ^, backreferences) are not
    reasoned about, so those repeats are left alone.
    """
    writer = _PossessiveWriter(tree)
    items = writer.sequence(tree.items, tree.flags, frozenset())
    if not writer.changed:
        return None
    return Rewrite(items, f"possessive {', '.join(writer.changed)} (nothing after them can "
                          "start with a character they match, so giving one back never helps)")


class _FirstSets:
    """The characters each part of a pattern needs at the position it starts.

    For a part P and a position p before the end of the input, the set holds
    every character s[p] can be for P to match at p. None means P's success
    there depends on more than s[p]. Sets are taken over the pattern's sample
    alphabet (generate.alphabet), which meets every class the pattern uses.
    """

    def __init__(self, tree: Tree):
        self._alphabet = alphabet(tree)
        self._chars: dict = {}

    def chars(self, op, av, flags: int) -> frozenset:
        key = (op, tuple(av) if op is C.IN else av, flags)
        if key not in self._chars:
            self._chars[key] = frozenset(ch for ch in self._alphabet if accepts(op, av, flags, ch))
        return self._chars[key]

    def sequence(self, items, flags: int) -> tuple[frozenset | None, bool]:
        """(first set, whether the sequence can match the empty string)."""
        first: set[str] = set()
        for op, av in items:
            node_first, nullable = self.node(op, av, flags)
            if node_first is None:
                return None, False
            first |= node_first
            if not nullable:
                return frozenset(first), False
        return frozenset(first), True

    def node(self, op, av, flags: int) -> tuple[frozenset | None, bool]:
        if op in SINGLE_CHARACTER_OPS:
            return self.chars(op, av, flags), False
        if op is C.SUBPATTERN:
            return self.sequence(av[3], scoped_flags(flags, av))
        if op is C.ATOMIC_GROUP:
            return self.sequence(av, flags)
        if op in REPEATS:
            first, nullable = self.sequence(av[2], flags)
            return first, nullable or av[0] == 0
        if op is C.BRANCH:
            return self._branch(av[1], flags)
        if op is C.AT and av is C.AT_END:
            # Before the end, $ matches only in front of a newline (with or
            # without MULTILINE), so whatever follows it needs s[p] == '\n' too.
            return frozenset("\n"), False
        if op is C.AT and av is C.AT_END_STRING:
            return frozenset(), False   # \Z never matches before the end
        return None, False

    def _branch(self, alternatives, flags: int) -> tuple[frozenset | None, bool]:
        first: set[str] = set()
        nullable = False
        for alternative in alternatives:
            alternative_first, alternative_nullable = self.sequence(alternative, flags)
            if alternative_first is None:
                return None, False
            first |= alternative_first
            nullable = nullable or alternative_nullable
        return frozenset(first), nullable

    def follow(self, items, flags: int, after: frozenset | None) -> frozenset | None:
        """First set of items followed by a continuation whose first set is after."""
        first, nullable = self.sequence(items, flags)
        if first is None or not nullable:
            return first
        return None if after is None else first | after


class _PossessiveWriter:
    """Rebuilds a tree, making each eligible greedy repeat possessive."""

    def __init__(self, tree: Tree):
        self._sets = _FirstSets(tree)
        self._names = tree.group_names
        self.changed: list[str] = []

    def sequence(self, items, flags: int, after: frozenset | None) -> list:
        rebuilt = []
        for index, (op, av) in enumerate(items):
            follow = self._sets.follow(items[index + 1:], flags, after)
            rebuilt.append(self._node(op, av, flags, follow))
        return rebuilt

    def _node(self, op, av, flags: int, follow: frozenset | None):
        if op is C.MAX_REPEAT and self._can_be_possessive(av, flags, follow):
            possessive = (C.POSSESSIVE_REPEAT, av)
            self.changed.append(f"{write_node(op, av, self._names)} -> "
                                f"{write_node(*possessive, self._names)}")
            return possessive
        if op in REPEATS:
            low, high, body = av
            body_first, _ = self._sets.sequence(body, flags)
            # A round of the body is followed by another round or by what follows the repeat.
            again = None if body_first is None or follow is None else body_first | follow
            return (op, (low, high, self.sequence(body, flags, again)))
        if op is C.SUBPATTERN:
            group, add_flags, del_flags, body = av
            inner = self.sequence(body, scoped_flags(flags, av), follow)
            return (op, (group, add_flags, del_flags, inner))
        if op is C.ATOMIC_GROUP:
            return (op, self.sequence(av, flags, follow))
        if op is C.BRANCH:
            return (op, (None, [self.sequence(alt, flags, follow) for alt in av[1]]))
        return (op, av)   # lookarounds and conditionals run in their own context: left alone

    def _can_be_possessive(self, av, flags: int, follow: frozenset | None) -> bool:
        low, high, body = av
        if follow is None or low == high or not _is_single_character(body):
            return False
        return not follow & self._sets.chars(*body[0], flags)


# --- (3) collapsing redundancy ----------------------------------------------

def collapse_rewrite(tree: Tree) -> Rewrite | None:
    """Remove redundancy that gives the matcher several ways to match the
    same text: duplicate alternatives, nested repeats of one character class,
    and adjacent repeats of the same class. Each rule says why it is exact."""
    collapser = _Collapser(tree)
    items = collapser.sequence(tree.items)
    if not collapser.changed:
        return None
    return Rewrite(items, "collapsed " + "; ".join(collapser.changed))


class _Collapser:
    """Rebuilds a tree bottom-up, applying the three collapsing rules."""

    def __init__(self, tree: Tree):
        self._names = tree.group_names
        # (X+)+ -> (X+) leaves the group's final text unchanged, but not the
        # texts it held on the way; only a backreference could observe those.
        self._has_backreferences = _contains_op(tree.items, (C.GROUPREF, C.GROUPREF_EXISTS))
        self.changed: list[str] = []

    def sequence(self, items) -> list:
        rebuilt: list = []
        for op, av in items:
            for node in self._collapse_node(op, av):
                if rebuilt and self._mergeable(rebuilt[-1], node):
                    rebuilt[-1] = self._merge(rebuilt[-1], node)
                else:
                    rebuilt.append(node)
        return rebuilt

    def _collapse_node(self, op, av) -> list:
        """The node, collapsed, as the list of nodes that replace it in its sequence."""
        op, av = _with_children(op, av, [self.sequence(child) for child in children(op, av)])
        if op is C.BRANCH:
            alternatives = self._unique(av)
            if len(alternatives) == 1:
                return alternatives[0]
            av = (None, alternatives)
        if op is C.SUBPATTERN and av[:3] == (None, 0, 0):
            # A non-capturing group without flags only groups; inside a
            # sequence its items can stand on their own, where they may
            # merge with their neighbours, e.g. .*(?:.*=) -> .*.*= -> .*=.
            return av[3]
        return [self._unnest((op, av))]

    def _unique(self, branch_av) -> list:
        """The alternatives without later copies of an earlier one.

        Exact: a copy is tried only after the identical alternative failed at
        the same position with the same groups, so it fails the same way.
        re's parser turns (a|a) into a(?:|), so this is where (a|a) shows up.
        """
        alternatives = branch_av[1]
        unique: list = []
        for alternative in alternatives:
            if alternative not in unique:
                unique.append(alternative)
        if len(unique) < len(alternatives):
            before = write_node(C.BRANCH, branch_av, self._names)
            self.changed.append(f"duplicate alternative {before} -> {self._alternatives_text(unique)}")
        return unique

    def _alternatives_text(self, alternatives: list) -> str:
        if len(alternatives) > 1:
            return write_node(C.BRANCH, (None, alternatives), self._names)
        return write_sequence(alternatives[0], self._names) or "(empty)"

    def _unnest(self, node):
        """(?:X+)+ -> X+ and (X+)+ -> (X+), for one character class X.

        Exact: cutting a run of X into rounds yields the same characters
        however it is cut, and greedy matching tries the one-round cut of each
        total length before any shorter total, so the first match found, and
        the text of the group's last round, are the same.
        """
        op, av = node
        if op is not C.MAX_REPEAT or av[1] != C.MAXREPEAT or len(av[2]) != 1:
            return node
        outer_low, _, (inner,) = av
        if _is_open_single_repeat(inner) and outer_low <= 1:
            inner_low, _, body = inner[1]
            collapsed = (C.MAX_REPEAT, (inner_low * outer_low, C.MAXREPEAT, body))
        elif self._is_repeatable_group(inner) and outer_low == 1:
            collapsed = inner
        else:
            return node
        self.changed.append(f"{write_node(*node, self._names)} -> {write_node(*collapsed, self._names)}")
        return collapsed

    def _is_repeatable_group(self, node) -> bool:
        """A capturing group around X+ alone, which (X+)+ may replace.

        X* is excluded: (X*)+ may end on an empty round that sets the group
        to an empty span where (X*) keeps the whole run.
        """
        if node[0] is not C.SUBPATTERN or self._has_backreferences:
            return False
        group, add_flags, del_flags, body = node[1]
        if group is None or add_flags or del_flags or len(body) != 1:
            return False
        return _is_open_single_repeat(body[0]) and body[0][1][0] == 1

    @staticmethod
    def _mergeable(first, second) -> bool:
        if first[0] is not C.MAX_REPEAT or second[0] is not C.MAX_REPEAT:
            return False
        (low1, high1, body1), (low2, high2, body2) = first[1], second[1]
        if body1 != body2 or not _is_single_character(body1):
            return False
        bounded = C.MAXREPEAT not in (high1, high2)
        return low1 + low2 < C.MAXREPEAT and not (bounded and high1 + high2 >= C.MAXREPEAT)

    def _merge(self, first, second):
        """X{a,b}X{c,d} -> X{a+c,b+d}.

        Exact: greedy tries the totals of the two counts from the longest
        down; any split it revisits has a total already tried, ends at the
        same place and fails the same way, so the first total that works is
        the same as for one repeat. X holds no group, so no span can differ.
        """
        (low1, high1, body), (low2, high2, _) = first[1], second[1]
        high = C.MAXREPEAT if C.MAXREPEAT in (high1, high2) else high1 + high2
        merged = (C.MAX_REPEAT, (low1 + low2, high, body))
        self.changed.append(f"{write_sequence([first, second], self._names)} -> "
                            f"{write_node(*merged, self._names)}")
        return merged


# --- (4) where re.search starts -----------------------------------------------

def search_start_rewrite(tree: Tree, mode: str) -> Rewrite | None:
    """Under re.search, X{m,}... -> (?<!X)X{m,}...: start only where a run of
    the leading class X begins.

    Why this is needed: re.search retries the whole pattern at every position,
    so a leading X+ that scans a run of n characters and then fails fails
    again from each position inside the run, n*n steps in all (trailing
    \\s+$ is the classic case).
    Why meaning is kept: a match starting inside a run also exists one
    character earlier (the repeat takes that character too and the rest is
    unchanged), so the leftmost match, which is what search returns, never
    starts inside a run; refusing those positions changes no result.
    """
    if mode != "search" or not tree.items:
        return None
    op, av = tree.items[0]
    if op not in REPEATS or av[1] != C.MAXREPEAT or not _is_single_character(av[2]):
        return None
    guard = (C.ASSERT_NOT, (-1, av[2]))
    leading = write_sequence(av[2], tree.group_names)
    return Rewrite([guard] + tree.items,
                   f"search starts only where a run of {leading} begins (?<!{leading})")


def combined_rewrite(tree: Tree, mode: str) -> Rewrite | None:
    """The three exact rewrites applied in turn. Each keeps meaning, so their
    composition does; some hangs need two of them, e.g. .*.*=.* under search
    needs .*.* collapsed and the start guarded."""
    current, hows = tree, []
    for step in (collapse_rewrite, possessive_rewrite, partial(search_start_rewrite, mode=mode)):
        rewrite = step(current)
        if rewrite is not None:
            current = replace(current, items=rewrite.items)
            hows.append(rewrite.how)
    if len(hows) < 2:
        return None
    return Rewrite(current.items, "; then ".join(hows))


# --- (2) atomic groups --------------------------------------------------------

def atomic_rewrites(tree: Tree) -> list[Rewrite]:
    """One candidate per greedy repeat whose body can match one text in more
    than one way: (body)* -> (?>body)*.

    This does NOT keep meaning in general: once a round has matched, the
    engine never tries another way to cut that round, and a later part of the
    pattern may need one (^(.*a){3}$ does). It is offered because it defuses
    most exponential cases; only the differential test decides.
    """
    rewrites = []
    for location in _repeat_sites(tree.items):
        op, (low, high, body) = _node_at(tree.items, location)
        if not _has_choices(body):
            continue
        atomic = (op, (low, high, [(C.ATOMIC_GROUP, body)]))
        how = (f"atomic group: {write_node(op, (low, high, body), tree.group_names)} -> "
               f"{write_node(*atomic, tree.group_names)}")
        rewrites.append(Rewrite(_replace_at(tree.items, location, atomic), how))
    return rewrites


def _has_choices(body) -> bool:
    return not _is_single_character(body) and _contains_op(body, REPEATS + (C.BRANCH,))


# --- verification -------------------------------------------------------------

class _Verifier:
    """Checks candidate rewrites of one pattern against the same evidence."""

    def __init__(self, pattern: str, flags: int, mode: str, pumps: tuple[Pump, ...],
                 samples: int, seed: int, attack_chars: int, child: ChildMatcher):
        self._pattern, self._flags, self._mode = pattern, flags, mode
        self._pumps, self._samples, self._seed = pumps, samples, seed
        self._attack_chars = attack_chars
        self._child = child
        self._texts = sample(pattern, flags, samples, seed, pumps)
        self._groups = re.compile(pattern, flags).groups
        self._old_runs: dict[str, MatchRun] = {}

    def check(self, candidate: str, how: str) -> Fix | None:
        """The candidate's Fix, or None if it fails to compile or an attack is still slow."""
        try:
            same_groups = re.compile(candidate, self._flags).groups == self._groups
        except re.error:
            return None
        attack_seconds = self._attack_seconds(candidate)
        if attack_seconds is None:
            return None
        own_count = max(1, self._samples // OWN_SAMPLES_SHARE)
        own = sample(candidate, self._flags, own_count, self._seed, self._pumps)
        texts = list(dict.fromkeys(self._texts + own))
        agreed, disagreed, example = self._compare(candidate, texts, same_groups)
        if example is not None:
            how += f"; NOT equivalent: {example}"
        elif agreed == 0:
            how += "; not verified: the original timed out on every test string"
        return Fix(candidate, how, attack_seconds, agreed, disagreed)

    def _attack_seconds(self, candidate: str) -> float | None:
        """The slowest pump's best time on the candidate, or None if any is not fast."""
        worst = 0.0
        for pump in self._pumps:
            n = max(1, (self._attack_chars - len(pump.prefix) - len(pump.suffix)) // len(pump.pump))
            fastest = self._fastest_run(candidate, pump.attack(n))
            if fastest is None:
                return None
            worst = max(worst, fastest)
        return worst

    def _fastest_run(self, candidate: str, attack: str) -> float | None:
        """Best of up to ATTACK_REPEATS runs; None once a run times out or none is fast."""
        fastest = None
        for _ in range(ATTACK_REPEATS):
            run = self._child.time(candidate, self._flags, self._mode, attack, ATTACK_TIMEOUT_S)
            if run.timed_out:
                return None
            fastest = run.seconds if fastest is None else min(fastest, run.seconds)
            if fastest < FAST_S:
                return fastest
        return None

    def _compare(self, candidate: str, texts: list[str], same_groups: bool):
        """(agreed, disagreed, shortest counterexample or None) over texts."""
        old_runs = self._old(texts)
        new_runs = self._child.run(candidate, self._flags, self._mode, texts, SAMPLE_TIMEOUT_S)
        agreed = 0
        differing = []
        for text, old, new in zip(texts, old_runs, new_runs):
            if old.timed_out:
                continue   # the original is too slow on this text for us to know its answer
            if not new.timed_out and _visible(old, same_groups) == _visible(new, same_groups):
                agreed += 1
            else:
                differing.append((text, old, new))
        if not differing:
            return agreed, 0, None
        # The shortest is the easiest for a reader to check by hand.
        text, old, new = min(differing, key=lambda case: len(case[0]))
        example = (f"on {text!r} the original gives {_describe(old, same_groups)}, "
                   f"the rewrite gives {_describe(new, same_groups)}")
        return agreed, len(differing), example

    def _old(self, texts: list[str]) -> list[MatchRun]:
        """The original's runs, made once per text and shared by all candidates."""
        missing = [text for text in texts if text not in self._old_runs]
        runs = self._child.run(self._pattern, self._flags, self._mode, missing, SAMPLE_TIMEOUT_S)
        self._old_runs.update(zip(missing, runs))
        return [self._old_runs[text] for text in texts]


def _visible(run: MatchRun, with_groups: bool):
    """What a caller can observe: no match, the span, or every group's span too."""
    if run.regs is None:
        return None
    return run.regs if with_groups else run.regs[0]


def _describe(run: MatchRun, with_groups: bool) -> str:
    if run.timed_out:
        return f"no answer within {SAMPLE_TIMEOUT_S:g} s"
    if run.regs is None:
        return "no match"
    text = f"span {run.regs[0]}"
    if with_groups and len(run.regs) > 1:
        text += f", groups {list(run.regs[1:])}"
    return text


# --- tree surgery -------------------------------------------------------------

def _is_single_character(items) -> bool:
    return len(items) == 1 and items[0][0] in SINGLE_CHARACTER_OPS


def _is_open_single_repeat(node) -> bool:
    """X* or X+ (greedy, unbounded) for one character class X."""
    op, av = node
    if op is not C.MAX_REPEAT:
        return False
    low, high, body = av
    return low <= 1 and high == C.MAXREPEAT and _is_single_character(body)


def _contains_op(items, ops) -> bool:
    for op, av in items:
        if op in ops or any(_contains_op(child, ops) for child in children(op, av)):
            return True
    return False


def _with_children(op, av, kids: list[list]):
    """The node (op, av) with its child sequences replaced, in children() order."""
    if op is C.SUBPATTERN:
        return (op, (av[0], av[1], av[2], kids[0]))
    if op in REPEATS:
        return (op, (av[0], av[1], kids[0]))
    if op is C.ATOMIC_GROUP:
        return (op, kids[0])
    if op is C.BRANCH:
        return (op, (None, kids))
    if op in (C.ASSERT, C.ASSERT_NOT):
        return (op, (av[0], kids[0]))
    if op is C.GROUPREF_EXISTS:
        return (op, (av[0], kids[0], kids[1] if len(kids) > 1 else None))
    return (op, av)


def _repeat_sites(items, location: tuple = ()):
    """Locations of every greedy repeat, outermost first.

    A location alternates node indexes and child slots: (2, 0, 1) is node 1
    of the first child sequence of node 2.
    """
    for index, (op, av) in enumerate(items):
        here = location + (index,)
        if op is C.MAX_REPEAT:
            yield here
        for slot, child in enumerate(children(op, av)):
            yield from _repeat_sites(child, here + (slot,))


def _node_at(items, location: tuple):
    node = items[location[0]]
    for slot, index in zip(location[1::2], location[2::2]):
        node = children(*node)[slot][index]
    return node


def _replace_at(items, location: tuple, new_node) -> list:
    index = location[0]
    if len(location) == 1:
        replacement = new_node
    else:
        op, av = items[index]
        kids = children(op, av)
        slot = location[1]
        kids[slot] = _replace_at(kids[slot], location[2:], new_node)
        replacement = _with_children(op, av, kids)
    return items[:index] + [replacement] + items[index + 1:]


# --- writing a tree back as pattern text --------------------------------------

_AT_TEXT = {
    C.AT_BEGINNING: "^", C.AT_BEGINNING_STRING: r"\A", C.AT_BOUNDARY: r"\b",
    C.AT_NON_BOUNDARY: r"\B", C.AT_END: "$", C.AT_END_STRING: r"\Z",
}
_CATEGORY_TEXT = {
    C.CATEGORY_DIGIT: r"\d", C.CATEGORY_NOT_DIGIT: r"\D", C.CATEGORY_SPACE: r"\s",
    C.CATEGORY_NOT_SPACE: r"\S", C.CATEGORY_WORD: r"\w", C.CATEGORY_NOT_WORD: r"\W",
}
_LOOK_TEXT = {
    (C.ASSERT, 1): "(?=", (C.ASSERT, -1): "(?<=", (C.ASSERT_NOT, 1): "(?!", (C.ASSERT_NOT, -1): "(?<!",
}
_FLAG_LETTERS = (
    (C.SRE_FLAG_ASCII, "a"), (C.SRE_FLAG_IGNORECASE, "i"), (C.SRE_FLAG_LOCALE, "L"),
    (C.SRE_FLAG_MULTILINE, "m"), (C.SRE_FLAG_DOTALL, "s"), (C.SRE_FLAG_UNICODE, "u"),
    (C.SRE_FLAG_VERBOSE, "x"),
)
_REPEAT_SUFFIX = {C.MAX_REPEAT: "", C.MIN_REPEAT: "?", C.POSSESSIVE_REPEAT: "+"}
# Nodes whose text a quantifier can follow directly; anything else is wrapped in (?:...).
_ATOMS = SINGLE_CHARACTER_OPS + (C.BRANCH, C.ATOMIC_GROUP, C.GROUPREF, C.GROUPREF_EXISTS)


def write_pattern(items, tree: Tree) -> str:
    """Pattern text that re parses back to items, with tree's inline flags.

    It is compiled with the caller's flags as before, so only the flags the
    original text set inline are written out.
    """
    letters = _flag_letters(tree.inline_flags)
    return (f"(?{letters})" if letters else "") + write_sequence(items, tree.group_names)


def write_sequence(items, names: dict) -> str:
    return "".join(write_node(op, av, names) for op, av in items)


def write_node(op, av, names: dict) -> str:
    """One node as pattern text. Alternations always get their own (?:...),
    so a node's text never changes meaning next to its neighbours."""
    if op is C.LITERAL:
        return _escape(chr(av))
    if op is C.NOT_LITERAL:
        return f"[^{_escape(chr(av))}]"
    if op is C.ANY:
        return "."
    if op is C.IN:
        return _write_class(av)
    if op is C.BRANCH:
        return "(?:" + "|".join(write_sequence(alt, names) for alt in av[1]) + ")"
    if op is C.SUBPATTERN:
        return _write_group(av, names)
    if op in REPEATS:
        return _write_repeat(op, av, names)
    if op is C.ATOMIC_GROUP:
        return f"(?>{write_sequence(av, names)})"
    if op is C.AT:
        return _AT_TEXT[av]
    if op in (C.ASSERT, C.ASSERT_NOT):
        direction, body = av
        return _LOOK_TEXT[op, direction] + write_sequence(body, names) + ")"
    if op is C.GROUPREF:
        # (?:\1) rather than \1: a digit written right after \1 would extend the number.
        return f"(?P={names[av]})" if av in names else f"(?:\\{av})"
    if op is C.GROUPREF_EXISTS:
        group, yes, no = av
        no_text = "" if no is None else "|" + write_sequence(no, names)
        return f"(?({group}){write_sequence(yes, names)}{no_text})"
    raise ValueError(f"cannot write {op} back as pattern text")


def _write_group(av, names: dict) -> str:
    group, add_flags, del_flags, body = av
    text = write_sequence(body, names)
    if add_flags or del_flags:
        removed = f"-{_flag_letters(del_flags)}" if del_flags else ""
        text = f"(?{_flag_letters(add_flags)}{removed}:{text})"
    if group is None:
        # A plain (?:...) only groups; the parser drops it before a quantifier
        # and write_node gives alternations their own, so the body alone is enough.
        return text
    if group in names:
        return f"(?P<{names[group]}>{text})"
    return f"({text})"


def _write_repeat(op, av, names: dict) -> str:
    low, high, body = av
    text = write_sequence(body, names)
    if not _is_atom(body):
        text = f"(?:{text})"
    return text + _quantifier(low, high) + _REPEAT_SUFFIX[op]


def _is_atom(body) -> bool:
    if len(body) != 1:
        return False
    op, av = body[0]
    if op is C.SUBPATTERN:
        group, add_flags, del_flags, _ = av
        return group is not None or bool(add_flags or del_flags)
    return op in _ATOMS


def _quantifier(low: int, high: int) -> str:
    if high == C.MAXREPEAT:
        return {0: "*", 1: "+"}.get(low, f"{{{low},}}")
    if (low, high) == (0, 1):
        return "?"
    if low == high:
        return f"{{{low}}}"
    return f"{{{low},{high}}}"


def _write_class(items) -> str:
    negated = any(op is C.NEGATE for op, _ in items)
    parts = []
    for op, av in items:
        if op is C.LITERAL:
            parts.append(_escape(chr(av)))
        elif op is C.RANGE:
            parts.append(f"{_escape(chr(av[0]))}-{_escape(chr(av[1]))}")
        elif op is C.CATEGORY:
            parts.append(_CATEGORY_TEXT[av])
    if not negated and len(parts) == 1 and items[0][0] is C.CATEGORY:
        return parts[0]
    return "[" + ("^" if negated else "") + "".join(parts) + "]"


def _escape(ch: str) -> str:
    """One character as pattern text that means exactly that character.

    Control and non-ASCII characters become \\x, \\u or \\U escapes, so the
    text survives any terminal and file encoding, and re.VERBOSE (which drops
    raw whitespace) cannot change it; re.escape covers spaces and '#'.
    """
    if ch.isascii() and ch.isprintable():
        return re.escape(ch)
    code = ord(ch)
    if code <= 0xFF:
        return f"\\x{code:02x}"
    if code <= 0xFFFF:
        return f"\\u{code:04x}"
    return f"\\U{code:08x}"


def _flag_letters(flags: int) -> str:
    return "".join(letter for bit, letter in _FLAG_LETTERS if flags & bit)
