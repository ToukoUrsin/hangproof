"""Rule: make a greedy repeat possessive where giving characters back can
never lead to a match the full run misses.

A possessive repeat never backtracks, which removes the give-back work
behind most polynomial hangs. Two conditions show it is safe, each proved in
its method's docstring: nothing after the repeat can start with a character
it matches, or the rest of the pattern still matches from the end of the full
run (the rule that fixes the Cloudflare WAF regex).
"""
from __future__ import annotations

from itertools import combinations
from re import _constants as C

from ...sre_tree import REPEATS, SINGLE_CHARACTER_OPS, Tree, scoped_flags
from ...firstchars import FirstSets
from ...model import FixStep
from ..tree import BACKREFERENCES, Rewrite, alternatives_of, contains_op, flatten_groups, \
    is_single_character
from ..writer import write_node


def _is_run_of_one_class(items) -> bool:
    """[X{a,}]: a greedy, unbounded repeat of one class with a >= 1."""
    if len(items) != 1:
        return False
    op, av = items[0]
    return op is C.MAX_REPEAT and av[0] >= 1 and av[1] == C.MAXREPEAT and is_single_character(av[2])


def possessive_rewrite(tree: Tree) -> Rewrite | None:
    """R -> R+ (a possessive repeat) wherever giving characters back could
    never lead to a match the full run misses. Two conditions show that;
    each _PossessiveWriter method below proves its own. Parts that test more
    than characters (lookarounds, \\b, ^, backreferences) are not reasoned
    about, so a repeat followed by one is left alone.
    """
    writer = _PossessiveWriter(tree)
    items = writer.sequence(tree.items, tree.flags, frozenset(), continuation=[])
    if not writer.steps:
        return None
    return Rewrite(items, tuple(writer.steps))


class _PossessiveWriter:
    """Rebuilds a tree, making each eligible greedy repeat possessive."""

    def __init__(self, tree: Tree):
        self._sets = FirstSets(tree)
        self._names = tree.group_names
        self._has_backreferences = contains_op(tree.items, BACKREFERENCES)
        self.steps: list[FixStep] = []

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
            self.steps.append(FixStep("possessive", write_node(op, av, self._names),
                                      write_node(*possessive, self._names), reason))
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
        if follow is None or not is_single_character(body):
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
        for op, item in flatten_groups(to_end):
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
        alternatives = alternatives_of(body)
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
        for alternative in alternatives_of(av[2]):
            first, _ = self._sets.sequence(alternative, flags)
            if first is None or (first & region and not is_single_character(alternative)):
                return False
        return True

    def _possessive_run_alternatives(self, body, flags: int, follow: frozenset) -> list:
        r"""The body of a loop (B1|...|A|...|Bk)* (greedy or lazy), with the
        run X{a,} of each alternative A made possessive when A is that run
        alone (a >= 1) or one character class P inside X followed by it (any
        a), and no other alternative, and nothing after the loop, can start
        with an X. ([^\]]+|\][^\]]|\]\][^>])* and (?:"[^"]*"|\s[^<'">/]*)*? are the
        classic cases.

        Exact. A round of A that stops inside a run of X leaves an X next,
        where no other alternative and nothing after the loop can start:
        only another round of A goes on (when that X is also a P), and every
        way on reaches the run's end inside such a round, in the same state
        as the longer round tried first (greedily within the round; a split
        only uses up rounds, so an upper bound leaves it no more ways on).
        So no match uses a round that stops inside a run, and the possessive
        form only drops those rounds. A group around the body holds the last
        round, which in every match runs to the run's end, in both forms.
        """
        group = body[0] if len(body) == 1 and body[0][0] is C.SUBPATTERN else None
        if group is not None and (group[1][1] or group[1][2]):
            return body
        inner = group[1][3] if group else body
        if len(inner) != 1 or inner[0][0] is not C.BRANCH:
            return body
        alternatives = inner[0][1][1]
        firsts = [self._sets.sequence(alternative, flags) for alternative in alternatives]
        if any(first is None or nullable for first, nullable in firsts):
            return body
        rebuilt = []
        for index, alternative in enumerate(alternatives):
            others = frozenset().union(follow, *(first for other, (first, _) in enumerate(firsts)
                                                 if other != index))
            run = self._run_alternative(alternative, flags)
            if run is not None and not self._sets.chars(*run[1][2][0], flags) & others:
                possessive = (C.POSSESSIVE_REPEAT, run[1])
                self.steps.append(FixStep("possessive", write_node(*run, self._names),
                                          write_node(*possessive, self._names),
                                          "only another round of the same run could go on "
                                          "inside it"))
                alternative = alternative[:-1] + [possessive]
            rebuilt.append(alternative)
        branch = [(C.BRANCH, (None, rebuilt))]
        return [(C.SUBPATTERN, (*group[1][:3], branch))] if group else branch

    def _run_alternative(self, alternative, flags: int):
        """The run X{a,} of an alternative that is [X{a,}] or [P, X{a,}] with
        P one character class inside X; None for any other alternative."""
        op, av = alternative[-1]
        if op is not C.MAX_REPEAT or av[1] != C.MAXREPEAT or not is_single_character(av[2]):
            return None
        run = alternative[-1]
        if len(alternative) == 1:
            return run if av[0] >= 1 else None   # a round of X* alone could be empty
        if len(alternative) == 2 and alternative[0][0] in SINGLE_CHARACTER_OPS and \
                self._sets.chars(*alternative[0], flags) <= self._sets.chars(*run[1][2][0], flags):
            return run
        return None

    def _node(self, op, av, flags: int, follow: frozenset | None, to_end: list | None):
        """The node with eligible repeats inside it made possessive."""
        if op in REPEATS:
            low, high, body = av
            if op in (C.MAX_REPEAT, C.MIN_REPEAT) and follow is not None:
                body = self._possessive_run_alternatives(body, flags, follow)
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
