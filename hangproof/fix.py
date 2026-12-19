"""Suggest a rewrite that cannot hang, and check that it means the same.

A rewrite is only offered with evidence. The attack string must now run in
under 10 ms (timed in a child process, like the proof), and the old and new
patterns must give the same answer (match or not, the span, and every group's
span when the groups are unchanged) on thousands of generated strings. A
candidate that is fast but disagrees is still returned, with verified False
and the shortest string they disagree on as its counterexample, so a report
can say why no safe rewrite was found. Every returned fix also carries its
residual: what a fresh static analysis of the rewrite still finds, so a fix
that only defuses the measured attack never reads as linear.

Rewrites are tried from the most to the least certain. Possessive repeats,
collapsing redundancy and guarding where re.search starts preserve meaning by
construction (each says why next to its code), alone or combined. An atomic
group does not in general, so it comes last and rests on the differential
test alone.
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass, replace
from functools import partial
from itertools import combinations
from re import _constants as C

from . import ambiguity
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
RESIDUAL_FLOOR_S = 0.001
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
    verified rewrite that a fresh analysis finds safe; else the verified
    rewrite that runs the attacks still found in it fastest (its residual
    says how fast, even when that is still slow); else the fast
    candidate with the fewest disagreements (verified False, with a
    counterexample); None when no candidate even defuses the attacks.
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
    best = closest = None
    best_seconds = math.inf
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
            if not fix.verified:
                if closest is None or fix.disagreed < closest.disagreed:
                    closest = fix
                continue
            remaining, seconds = verifier.residual(candidate)
            if remaining == "safe":
                return replace(fix, residual=remaining)
            # Times under a millisecond are noise; only a clear speed-up replaces an earlier pick.
            if best is None or (best_seconds > RESIDUAL_FLOOR_S and seconds < best_seconds / 2):
                best, best_seconds = replace(fix, residual=remaining), seconds
        if best is None and closest is not None:
            best = replace(closest, residual=verifier.residual(closest.pattern)[0])
    return best


def _candidates(tree: Tree, mode: str):
    exact = (collapse_rewrite(tree), possessive_rewrite(tree),
             search_start_rewrite(tree, mode), combined_rewrite(tree, mode))
    yield from (rewrite for rewrite in exact if rewrite is not None)
    yield from atomic_rewrites(tree)


# --- (1) possessive repeats -------------------------------------------------

def possessive_rewrite(tree: Tree) -> Rewrite | None:
    """R -> R+ (a possessive repeat) wherever giving characters back could
    never lead to a match the full run misses. Two conditions show that;
    each _PossessiveWriter method below proves its own. Parts that test more
    than characters (lookarounds, \\b, ^, backreferences) are not reasoned
    about, so a repeat followed by one is left alone.
    """
    writer = _PossessiveWriter(tree)
    items = writer.sequence(tree.items, tree.flags, frozenset(), continuation=[])
    if not writer.changed:
        return None
    return Rewrite(items, "possessive " + "; ".join(writer.changed))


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
        self._has_backreferences = _contains_op(tree.items, _BACKREFERENCES)
        self.changed: list[str] = []

    def sequence(self, items, flags: int, after: frozenset | None,
                 continuation: list | None = None) -> list:
        """items rebuilt. continuation is what follows items up to the end of
        the pattern, when that is all that can follow them (items at the top
        level, or inside top-level groups and alternatives); else None."""
        rebuilt = []
        for index, (op, av) in enumerate(items):
            rest = items[index + 1:]
            follow = self._sets.follow(rest, flags, after)
            to_end = None if continuation is None else rest + continuation
            reason = self._reason(op, av, flags, follow, to_end)
            if reason is None:
                rebuilt.append(self._node(op, av, flags, follow, to_end))
                continue
            possessive = (C.POSSESSIVE_REPEAT, av)
            self.changed.append(f"{write_node(op, av, self._names)} -> "
                                f"{write_node(*possessive, self._names)} ({reason})")
            rebuilt.append(possessive)
        return rebuilt

    def _reason(self, op, av, flags: int, follow, to_end) -> str | None:
        """Why the repeat (op, av) may become possessive, or None if it may not.

        to_end is what follows the repeat up to the end of the pattern, or
        None when more than that can follow it.
        """
        if op is not C.MAX_REPEAT or av[0] == av[1]:
            return None
        if self._nothing_follows_from_its_class(av, flags, follow):
            return "nothing after it can start with a character it matches"
        if to_end is not None and self._rest_absorbs_give_back(av, flags, to_end):
            return "what follows still matches from the end of the full run"
        return None

    def _nothing_follows_from_its_class(self, av, flags: int, follow) -> bool:
        """X{m,n} for one character class X, when no character X matches can
        start what follows.

        Proof: backtracking hands back characters X matched. For the rest to
        succeed at one of those positions it must accept that character
        first, since an empty rest would already have succeeded at the
        furthest position (or, under fullmatch, fails at every position
        before the end). With the sets disjoint, every position the
        possessive form skips would have failed anyway.
        """
        body = av[2]
        if follow is None or not _is_single_character(body):
            return False
        return not follow & self._sets.chars(*body[0], flags)

    def _rest_absorbs_give_back(self, av, flags: int, to_end) -> bool:
        """A repeat R whose rounds match one way, when what follows it to the
        end of the pattern, F, is a run of items that let a match through R's
        end. (Only R's own alternative of an alternation is affected: if F
        fails, R behaves the same in both forms.)

        Call an item transparent if (D) no character R can consume can start
        it, or (S) it is X{0,} and every alternative of X that can start with
        such a character is one character long.

        Proof. Rounds of R match one way each (_one_way_region), so R can end
        only after its k-th round, and greedy matching reaches the last such
        end e first; the possessive form keeps only e. Every character before
        e that R consumed lies in R's region. Greedy tries F at e first, so
        the two forms differ only if F fails at e but matches from an earlier
        end p. Take that match: items I1..Im of F consume consecutive pieces.
        A piece that starts before e starts with a region character, so a D
        item there is empty and an S item consists of one-character rounds
        while inside the region. Items whose pieces end before e can match
        empty from e (S items and empty D items are nullable). The item
        whose piece crosses e is an S item, and its rounds after e are a
        match of it from e. Later items match as before, and nothing can
        see the difference, since patterns with backreferences are left
        alone. If no piece reaches e, the match ended inside the region:
        impossible under fullmatch, and under match or search F then matches
        empty at e too. Either way F matches at e: a contradiction. A
        non-nullable D item cannot match inside the region, so the scan can
        stop at the first one.
        """
        if self._has_backreferences:
            return False
        region = self._one_way_region(av[2], flags)
        if region is None:
            return False
        for op, item in _linear(to_end):
            first, nullable = self._sets.node(op, item, flags)
            if first is None:
                return False
            if not first & region:
                if not nullable:
                    return True
            elif not self._one_character_rounds_where(op, item, region, flags):
                return False
        return True

    def _one_way_region(self, body, flags: int) -> frozenset | None:
        """The characters a round of body can consume, if every round can
        match a given text in at most one way; None otherwise.

        One way: every alternative is a fixed string of character classes,
        and no two alternatives can match at the same place, because at
        some position their classes share no character.
        """
        alternatives = _alternatives(body)
        for alternative in alternatives:
            if not alternative or any(op not in SINGLE_CHARACTER_OPS for op, _ in alternative):
                return None
        for first, second in combinations(alternatives, 2):
            if all(self._sets.chars(*a, flags) & self._sets.chars(*b, flags)
                   for a, b in zip(first, second)):
                return None
        return frozenset().union(*(self._sets.chars(*node, flags)
                                   for alternative in alternatives for node in alternative))

    def _one_character_rounds_where(self, op, av, region: frozenset, flags: int) -> bool:
        """Kind S: X{0,} whose alternatives that can start with a region
        character are one character long."""
        if op not in (C.MAX_REPEAT, C.MIN_REPEAT) or av[0] != 0 or av[1] != C.MAXREPEAT:
            return False
        for alternative in _alternatives(av[2]):
            first, _ = self._sets.sequence(alternative, flags)
            if first is None or (first & region and not _is_single_character(alternative)):
                return False
        return True

    def _node(self, op, av, flags: int, follow: frozenset | None, to_end: list | None):
        """The node with eligible repeats inside it made possessive."""
        if op in REPEATS:
            low, high, body = av
            body_first, _ = self._sets.sequence(body, flags)
            # A round of the body is followed by another round or by what follows the repeat.
            again = None if body_first is None or follow is None else body_first | follow
            return (op, (low, high, self.sequence(body, flags, again)))
        if op is C.SUBPATTERN:
            group, add_flags, del_flags, body = av
            # The to-the-end reasoning compares characters under one set of flags.
            inner_to_end = None if add_flags or del_flags else to_end
            inner = self.sequence(body, scoped_flags(flags, av), follow, inner_to_end)
            return (op, (group, add_flags, del_flags, inner))
        if op is C.ATOMIC_GROUP:
            return (op, self.sequence(av, flags, follow))
        if op is C.BRANCH:
            alternatives = [self.sequence(alt, flags, follow, to_end) for alt in av[1]]
            return (op, (None, alternatives))
        return (op, av)   # lookarounds and conditionals run in their own context: left alone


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
        self._has_backreferences = _contains_op(tree.items, _BACKREFERENCES)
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
    """Under re.search, put (?<!X) in front of a repeat R = B{m,} that starts
    the pattern, or starts one of its top-level alternatives, where X holds
    the characters that are a whole round of B on their own.

    Why this is needed: re.search retries the whole pattern at every
    position, so a leading R that scans a run of n characters and then
    fails fails again from each position inside the run, n*n steps in all
    (trailing \\s+$ is the classic case).

    Why meaning is kept: if an alternative matches from i and s[i-1] is in
    X, it also matches from i-1: R takes s[i-1] as one more round and
    everything after R matches as before, from the same position. (No
    backreference could see the extra round: patterns with any are left
    alone.) So at the leftmost start, which is what re.search reports, no
    alternative that the guard blocks could have matched; the alternatives
    are tried in the same order with the same outcomes, and the guard is
    zero-width inside any group, so every span is unchanged.
    """
    if mode != "search" or _contains_op(tree.items, _BACKREFERENCES):
        return None
    guarded: list[str] = []
    items = _guard_leading_repeat(tree.items, guarded, tree.group_names)
    if not guarded:
        return None
    return Rewrite(items, "search starts only where a run of the leading repeat begins: "
                          + "; ".join(guarded))


def _guard_leading_repeat(items, guarded: list[str], names: dict) -> list:
    """items with a guard before each repeat that can come first in a match,
    looking through leading groups and alternations; notes go to guarded."""
    if not items:
        return items
    (op, av), rest = items[0], items[1:]
    if op in (C.MAX_REPEAT, C.MIN_REPEAT) and av[1] == C.MAXREPEAT:
        rounds = [alternative[0] for alternative in _alternatives(av[2])
                  if _is_single_character(alternative)]
        if not rounds:
            return items
        guard = (C.ASSERT_NOT, (-1, [_union(rounds)]))
        guarded.append(f"{write_node(*guard, names)} before {write_node(op, av, names)}")
        return [guard] + items
    if op is C.SUBPATTERN:
        group, add_flags, del_flags, body = av
        inner = _guard_leading_repeat(body, guarded, names)
        return [(op, (group, add_flags, del_flags, inner))] + rest
    if op is C.BRANCH:
        alternatives = [_guard_leading_repeat(alternative, guarded, names) for alternative in av[1]]
        return [(op, (None, alternatives))] + rest
    return items


def _union(nodes: list):
    """One node matching any character one of the one-character nodes matches."""
    if len(nodes) == 1:
        return nodes[0]
    members = []
    for op, av in nodes:
        if op is C.LITERAL:
            members.append((op, av))
        elif op is C.IN and not any(item_op is C.NEGATE for item_op, _ in av):
            members.extend(av)
        else:
            return (C.BRANCH, (None, [[node] for node in nodes]))
    return (C.IN, members)


def combined_rewrite(tree: Tree, mode: str) -> Rewrite | None:
    """The three exact rewrites applied in turn. Each keeps meaning, so their
    composition does; some hangs need all three, e.g. .*.*=.* under search
    needs .*.* collapsed, the start guarded and the last .* possessive.

    The start is guarded before repeats become possessive because the
    guard's proof relies on the leading repeat still trying every count.
    """
    current, hows = tree, []
    for step in (collapse_rewrite, partial(search_start_rewrite, mode=mode), possessive_rewrite):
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
        agreed, disagreed, counterexample, difference = self._compare(candidate, texts, same_groups)
        if difference is not None:
            how += f"; NOT equivalent: {difference}"
        elif agreed == 0:
            how += "; not verified: the original timed out on every test string"
        return Fix(candidate, how, attack_seconds, agreed, disagreed, counterexample=counterexample)

    def residual(self, candidate: str) -> tuple[str, float]:
        """What a fresh static analysis of the rewrite still finds, and the
        slowest best time the rewrite takes on the attacks it names.

        The text is "safe", what could not be analysed, or the steepest pump
        left, e.g. "polynomial, degree 2", with the measured time beside it:
        the analysis over-approximates some constructs (it lets lookbehinds
        pass), so a static pump alone does not mean the rewrite is slow.
        """
        analysis = ambiguity.analyse(candidate, self._flags, self._mode)
        if not analysis.pumps:
            if analysis.unsupported:
                return "not fully analysed: " + "; ".join(analysis.unsupported), 0.0
            return "safe", 0.0
        seconds = max(self._best_time(candidate, self._attack(pump)) for pump in analysis.pumps)
        worst = analysis.pumps[0]
        found = "exponential" if worst.kind == "exponential" else f"polynomial, degree {worst.degree}"
        if seconds >= ATTACK_TIMEOUT_S:
            measured = f"the rewrite still runs its attack for over {ATTACK_TIMEOUT_S:g} s"
        else:
            measured = f"the rewrite runs its attack in {seconds * 1000:.2g} ms"
        return f"{found} (static finding; {measured} at {self._attack_chars:,} chars)", seconds

    def _attack_seconds(self, candidate: str) -> float | None:
        """The slowest pump's best time on the candidate, or None if any is not fast."""
        worst = max(self._best_time(candidate, self._attack(pump)) for pump in self._pumps)
        return worst if worst < FAST_S else None

    def _attack(self, pump: Pump) -> str:
        """The pump's attack string at (about) attack_chars characters."""
        n = max(1, (self._attack_chars - len(pump.prefix) - len(pump.suffix)) // len(pump.pump))
        return pump.attack(n)

    def _best_time(self, candidate: str, attack: str) -> float:
        """Best of up to ATTACK_REPEATS runs, stopping at the first fast one.
        A run killed at ATTACK_TIMEOUT_S ends the trial at that time."""
        best = math.inf
        for _ in range(ATTACK_REPEATS):
            run = self._child.time(candidate, self._flags, self._mode, attack, ATTACK_TIMEOUT_S)
            best = min(best, run.seconds)
            if run.timed_out or best < FAST_S:
                break
        return best

    def _compare(self, candidate: str, texts: list[str], same_groups: bool):
        """(agreed, disagreed, shortest differing text, how the answers differ) over texts."""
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
            return agreed, 0, None, None
        # The shortest is the easiest for a reader to check by hand.
        text, old, new = min(differing, key=lambda case: len(case[0]))
        difference = (f"on the counterexample the original gives {_describe(old, same_groups)}, "
                      f"the rewrite gives {_describe(new, same_groups)}")
        return agreed, len(differing), text, difference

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

_BACKREFERENCES = (C.GROUPREF, C.GROUPREF_EXISTS)


def _alternatives(items) -> list:
    """items as a list of alternatives, looking through nested alternations
    and through groups that change no flags (a group's boundaries do not
    change which texts it matches)."""
    if len(items) == 1:
        op, av = items[0]
        if op is C.BRANCH:
            return [nested for alternative in av[1] for nested in _alternatives(alternative)]
        if op is C.SUBPATTERN and not av[1] and not av[2]:
            return _alternatives(av[3])
    return [items]


def _linear(items) -> list:
    """items with every group that changes no flags opened up into its items."""
    linear = []
    for op, av in items:
        if op is C.SUBPATTERN and not av[1] and not av[2]:
            linear.extend(_linear(av[3]))
        else:
            linear.append((op, av))
    return linear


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
    prefix = f"(?{letters})" if letters else ""
    if len(items) == 1 and items[0][0] is C.BRANCH:
        # An alternation that is the whole pattern needs no group of its own.
        alternatives = items[0][1][1]
        return prefix + "|".join(write_sequence(alt, tree.group_names) for alt in alternatives)
    return prefix + write_sequence(items, tree.group_names)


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
