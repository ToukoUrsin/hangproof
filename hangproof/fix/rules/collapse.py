"""Rules that remove redundancy: several ways for the matcher to match the
same text, which is what makes backtracking exponential.

Each rule is a method of _Collapser with its proof of exactness: duplicate
and shadowed alternatives, nested repeats of one class ((X+)+), adjacent
repeats of one class (X*X+), a class repeated at both ends of a repeated body
((C* M C*)+), an optional between two stars of one class (X* M? X*), and a
loop whose one round already ends wherever several rounds can ((.*,)+).
They run in one bottom-up pass, because one collapse often exposes another.
"""
from __future__ import annotations

from re import _constants as C

from ...sre_tree import SINGLE_CHARACTER_OPS, Tree, children, scoped_flags, with_children
from ...model import FixStep
from ...firstchars import FirstSets
from ..tree import BACKREFERENCES, Rewrite, contains_op, groups_in, is_fixed_string, \
    is_open_single_repeat, is_open_star, is_single_character, referenced_groups, repeat_counts
from ..writer import write_node, write_sequence


def collapse_rewrite(tree: Tree) -> Rewrite | None:
    """Remove redundancy that gives the matcher several ways to match the
    same text: duplicate or shadowed alternatives, nested repeats of one
    character class, adjacent repeats of the same class, and a class repeated
    at both ends of a repeated body. Each rule says why it is exact."""
    collapser = _Collapser(tree)
    items = collapser.sequence(tree.items, tree.flags)
    if not collapser.steps:
        return None
    return Rewrite(items, tuple(collapser.steps))


# Nodes that test more than which characters are consumed.
_NOT_CHARACTERS = (C.AT, C.ASSERT, C.ASSERT_NOT, C.GROUPREF, C.GROUPREF_EXISTS)


def _character_nodes(items):
    """Every one-character node in items, at any depth."""
    for op, av in items:
        if op in SINGLE_CHARACTER_OPS:
            yield (op, av)
        for child in children(op, av):
            yield from _character_nodes(child)


def _run_in(node):
    """C{a,} (greedy, one class) for node itself or for a group changing no
    flags that holds only it; None otherwise."""
    op, av = node
    if op is C.SUBPATTERN and not av[1] and not av[2] and len(av[3]) == 1:
        op, av = node = av[3][0]
    if op is C.MAX_REPEAT and av[1] == C.MAXREPEAT and is_single_character(av[2]):
        return node
    return None


class _Collapser:
    """Rebuilds a tree bottom-up, applying the collapsing rules."""

    def __init__(self, tree: Tree):
        self._sets = FirstSets(tree)
        self._names = tree.group_names
        # (X+)+ -> (X+) leaves the group's final text unchanged, but not the
        # texts it held on the way; only a backreference could observe those.
        self._has_backreferences = contains_op(tree.items, BACKREFERENCES)
        self._referenced = referenced_groups(tree.items)
        self.steps: list[FixStep] = []

    def sequence(self, items, flags: int) -> list:
        rebuilt: list = []
        for op, av in items:
            for node in self._collapse_node(op, av, flags):
                absorbing = self._absorbing(rebuilt[-1], node, flags) if rebuilt else None
                if rebuilt and self._mergeable(rebuilt[-1], node):
                    rebuilt[-1] = self._merge(rebuilt[-1], node)
                elif absorbing is not None:
                    self._record("absorbed repeat", [rebuilt[-1], node], [absorbing],
                                 "the optional run can only take what the longer run gives back")
                    rebuilt[-1] = absorbing
                else:
                    rebuilt.append(node)
        folded = self._fold_optionals_between_stars(rebuilt, flags)
        return self._split_optionals_between_runs(self._skip_optional_tails(folded, flags), flags)

    def _skip_optional_tails(self, items: list, flags: int) -> list:
        r"""X{a,} (M? X{b,})? R -> X{a,} (M X{b,})? R for one character class
        X, b >= 1, M never empty and unable to start with an X, and R never
        empty, its first characters known and none of them an X. The group
        may hold a capture. (^[0-9]+(\.?[0-9]+)?$ is the classic case.)

        Exact. M can only match where the run of X ends. The first repeat
        is tried from the run's end down; at the run's end the group's M is
        tried first, the same attempt in both forms, and then the group is
        skipped and R tried there, again the same. Every other attempt of
        the original puts R inside the run, where its first character is an
        X, so it fails without matching anything; the rewrite makes the
        same attempts at the run's end and skips the doomed ones, so the
        first match, its span and the group are the same.
        """
        result = list(items)
        for index in range(len(result) - 2):
            first, optional, after = result[index:index + 3]
            tail = self._optional_tail(first, optional, flags)
            if tail is None or not self._cannot_start_in(result[index + 2:], first, flags):
                continue
            result[index + 1] = tail
            self._record("optional tail", [optional], [tail],
                         "without its optional part the group could only end inside the run")
        return result

    def _optional_tail(self, first, optional, flags: int):
        """(M X{b,})? for an optional (M? X{b,})? after the run first, else None."""
        if first[0] is not C.MAX_REPEAT or first[1][1] != C.MAXREPEAT:
            return None
        run = first[1][2]
        if not is_single_character(run) or optional[0] is not C.MAX_REPEAT:
            return None
        if optional[1][:2] != (0, 1):
            return None
        body = optional[1][2]
        group = body[0] if len(body) == 1 and body[0][0] is C.SUBPATTERN else None
        if group is not None and (group[1][1] or group[1][2]):
            return None
        inner = group[1][3] if group else body
        if len(inner) != 2 or not self._splits(first, inner[0], inner[1], flags):
            return None
        rebuilt = [*inner[0][1][2], inner[1]]
        if group is not None:
            rebuilt = [(C.SUBPATTERN, (group[1][0], 0, 0, rebuilt))]
        return (C.MAX_REPEAT, (0, 1, rebuilt))

    def _cannot_start_in(self, rest: list, first, flags: int) -> bool:
        """rest is never empty, and none of the characters it can start with is first's."""
        first_chars, nullable = self._sets.sequence(rest, flags)
        return (first_chars is not None and not nullable
                and not first_chars & self._sets.chars(*first[1][2][0], flags))

    def _split_optionals_between_runs(self, items: list, flags: int) -> list:
        r"""X{a,} (M)? X{b,} -> (?:X{a,} M X{b,}|X{a+b,}) for one character
        class X, b >= 1, and M that is never empty and cannot start with a
        character X matches. (\d*\.?\d+ is the classic case.)

        Exact. M can only match where the run of X ends: anywhere inside the
        run the next character is an X. The matcher tries the first
        repeat's counts from the longest down, so it tries M at the run's end
        before anything else, which is what the first alternative does (its
        X{a,} then tries the shorter counts too, where M fails at once, as in
        the original). Once M is skipped, X{b,} must start inside the run and
        runs greedily to its end; over the first repeat's counts, from the
        longest down, the ends it tries first are the run's end, then one
        less, and so on, each other attempt ending where one already failed
        with the same continuation. X{a+b,} tries the same ends in the same
        order. M's groups are those of the same attempt, and nothing else
        holds a group, so the first match and every span are the same.
        """
        split = list(items)
        for index in range(len(split) - 2):
            first, optional, again = split[index:index + 3]
            if self._splits(first, optional, again, flags):
                (low, _, run), body = first[1], optional[1][2]
                both = (C.MAX_REPEAT, (low + again[1][0], C.MAXREPEAT, run))
                replacement = (C.BRANCH, (None, [[first, *body, again], [both]]))
                self._record("optional between runs", [first, optional, again], [replacement],
                             "what is optional can only start where the run ends")
                split[index:index + 3] = [replacement]
                return self._split_optionals_between_runs(split, flags)
        return split

    def _splits(self, first, optional, again, flags: int) -> bool:
        if first[0] is not C.MAX_REPEAT or first[1][1] != C.MAXREPEAT:
            return False
        if again[0] is not C.MAX_REPEAT or again[1][1] != C.MAXREPEAT or again[1][0] < 1:
            return False
        run = first[1][2]
        if not is_single_character(run) or again[1][2] != run:
            return False
        if optional[0] is not C.MAX_REPEAT or optional[1][:2] != (0, 1):
            return False
        first_chars, nullable = self._sets.sequence(optional[1][2], flags)
        return (first_chars is not None and not nullable
                and not first_chars & self._sets.chars(*run[0], flags))

    def _fold_optionals_between_stars(self, items: list, flags: int) -> list:
        r"""X* (M)? X* -> X*(?:M X*)? for one character class X and M that is
        never empty and cannot start with a character X matches.

        Exact: M can only start where the run of X ends, so whenever M is
        skipped the two X* share one run, and their splits differ only in
        retrying the same positions. Both forms try M at the run's end
        first, then the positions after the run from the longest down, in
        the same order, so the first match and M's groups are the same.
        (\s*#?\s*$ is the classic case.)
        """
        folded = list(items)
        index = 0
        while index + 2 < len(folded):
            star, optional, again = folded[index:index + 3]
            if self._folds(star, optional, again, flags):
                body = optional[1][2]
                replacement = (C.MAX_REPEAT, (0, 1, body + [star]))
                self._record("fold optional", [star, optional, again], [star, replacement],
                             "what is optional cannot start inside the run of the star")
                folded[index + 1:index + 3] = [replacement]
            index += 1
        return folded

    def _folds(self, star, optional, again, flags: int) -> bool:
        if not is_open_star(star) or again != star:
            return False
        if optional[0] is not C.MAX_REPEAT or optional[1][:2] != (0, 1):
            return False
        first, nullable = self._sets.sequence(optional[1][2], flags)
        return first is not None and not nullable and not first & self._sets.chars(*star[1][2][0], flags)

    def _collapse_node(self, op, av, flags: int) -> list:
        """The node, collapsed, as the list of nodes that replace it in its sequence."""
        inner_flags = scoped_flags(flags, av) if op is C.SUBPATTERN else flags
        op, av = with_children(op, av, [self.sequence(child, inner_flags)
                                         for child in children(op, av)])
        if op is C.BRANCH:
            alternatives = self._drop_shadowed(self._unique(av), flags)
            if len(alternatives) == 1:
                return alternatives[0]
            av = (None, alternatives)
        if op is C.SUBPATTERN and av[:3] == (None, 0, 0):
            # A non-capturing group without flags only groups; inside a
            # sequence its items can stand on their own, where they may
            # merge with their neighbours, e.g. .*(?:.*=) -> .*.*= -> .*=.
            return av[3]
        unnested = self._one_class_loop(self._optional_run(self._unnest((op, av))), flags)
        one_round = self._one_round(unnested, flags)
        return one_round if one_round is not None else self._hoist(unnested, flags)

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
            self.steps.append(FixStep("duplicate alternative", before, self._alternatives_text(unique),
                                      "a copy is only tried after an identical alternative failed"))
        return unique

    def _drop_shadowed(self, alternatives: list, flags: int) -> list:
        """Drop an alternative that another one matches wherever it matches.

        Both are fixed strings of character classes of one length, and the
        other's classes contain the dropped one's, so where the dropped one
        matches, the other matches the very same text. Exact in two cases.
        The other comes earlier: it has already tried that text with the
        same continuation and failed, so the dropped one would fail too. The
        other comes later and the alternatives in between can never match
        there (they are never empty and cannot start with the same
        character): the same text is then tried with the same continuation,
        just one step later. Neither holds a
        group, so no span can differ. (In python-ldap's tokenizer, a doubled
        backslash is shadowed by "backslash, then any character".)
        """
        kept = list(alternatives)
        index = 0
        while index < len(kept):
            shadow = self._shadow_of(kept, index, flags)
            if shadow is None:
                index += 1
                continue
            dropped = kept.pop(index)
            self.steps.append(FixStep("shadowed alternative",
                                      write_sequence(dropped, self._names) or "(empty)", "(dropped)",
                                      f"{write_sequence(shadow, self._names)} matches the same text"))
        return kept

    def _shadow_of(self, alternatives: list, index: int, flags: int) -> list | None:
        """The alternative that shadows alternatives[index], or None."""
        dropped = alternatives[index]
        if not is_fixed_string(dropped):
            return None
        for earlier in alternatives[:index]:
            if self._contains_texts_of(earlier, dropped, flags):
                return earlier
        first = self._sets.chars(*dropped[0], flags)
        for later in alternatives[index + 1:]:
            if self._contains_texts_of(later, dropped, flags):
                return later
            later_first, nullable = self._sets.sequence(later, flags)
            if later_first is None or nullable or later_first & first:
                return None
        return None

    def _contains_texts_of(self, wider: list, narrower: list, flags: int) -> bool:
        """Both fixed strings of one length, each class of wider containing narrower's."""
        if not is_fixed_string(wider) or len(wider) != len(narrower):
            return False
        return all(self._sets.chars(*a, flags) <= self._sets.chars(*b, flags)
                   for a, b in zip(narrower, wider))

    def _hoist(self, node, flags: int) -> list:
        """(C* M C*){m,n} -> C*(M C*){m,n} for m >= 1, one character class C,
        and M that is never empty and cannot start with a character C matches.

        Exact: between two rounds the two C* share one run of C. M cannot
        start inside the run, so every way of sharing it puts the next M at
        the run's end; they differ only in how often that same attempt is
        retried, from the same state, with the same outcome. With the two
        merged, the run's end positions are still tried longest first, so
        the first match and every group in M are the same. The first round's
        leading C* moves in front of the loop, which needs m >= 1. (Python's
        semver last-number regex is the classic case.)
        """
        op, av = node
        if op is not C.MAX_REPEAT or av[0] < 1:
            return [node]
        low, high, body = av
        if len(body) < 3 or body[0] != body[-1] or not is_open_star(body[0]):
            return [node]
        middle_first, nullable = self._sets.sequence(body[1:-1], flags)
        star_class = self._sets.chars(*body[0][1][2][0], flags)
        if middle_first is None or nullable or middle_first & star_class:
            return [node]
        hoisted = [body[0], (C.MAX_REPEAT, (low, high, body[1:]))]
        self._record("hoist", [node], hoisted,
                     "the next round cannot start inside the run, so one star is enough")
        return hoisted

    def _record(self, rule: str, before: list, after: list, reason: str) -> None:
        self.steps.append(FixStep(rule, write_sequence(before, self._names),
                                  write_sequence(after, self._names), reason))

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
        if is_open_single_repeat(inner) and outer_low <= 1:
            inner_low, _, body = inner[1]
            collapsed = (C.MAX_REPEAT, (inner_low * outer_low, C.MAXREPEAT, body))
        elif self._is_repeatable_group(inner) and outer_low == 1:
            collapsed = inner
        else:
            return node
        self._record("nested repeat", [node], [collapsed],
                     "a run of one class is the same text however it is cut into rounds")
        return collapsed

    def _one_class_loop(self, node, flags: int):
        r"""B* -> S* (also B+ -> S+, and lazily) when every character B can
        consume is in one class S, B can also consume any one character of S
        alone (S itself is one of its one-character nodes), B is never empty,
        and B holds no group, anchor or lookaround. ((?:(?:
)?s)* -> s*.)

        Exact. Every round consumes characters of S, so the loop ends inside
        the run of S where it started, and it can reach every position of
        that run one character at a time. The greedy loop tries what follows
        it at a position only after every way of going on with more rounds
        from there, which reaches every later position of the run: so what
        follows is first tried at the run's end, then one less, and so on,
        the order S* tries. (Lazily, it is tried before going on: from the
        start up, as with S*?.) What follows sees only the position, so the
        first match and every span are the same.
        """
        op, av = node
        if op not in (C.MAX_REPEAT, C.MIN_REPEAT) or av[1] != C.MAXREPEAT or av[0] > 1:
            return node
        body = av[2]
        if is_single_character(body) or groups_in(body) or contains_op(body, _NOT_CHARACTERS):
            return node
        consumed = self._characters(body, flags)
        _, nullable = self._sets.sequence(body, flags)
        if consumed is None or nullable or self._single_characters(body, flags) != consumed:
            return node
        whole = next((n for n in _character_nodes(body) if self._sets.chars(*n, flags) == consumed),
                     None)
        if whole is None:
            return node
        loop = (op, (av[0], C.MAXREPEAT, [whole]))
        self._record("one-class loop", [node], [loop],
                     "every round is characters of one class, and one of them alone is a round")
        return loop

    def _characters(self, items, flags: int) -> frozenset | None:
        """Every character items can consume; None if a group changes flags."""
        found = frozenset()
        for op, av in items:
            if op is C.SUBPATTERN and (av[1] or av[2]):
                return None
            if op in SINGLE_CHARACTER_OPS:
                found |= self._sets.chars(op, av, flags)
            for child in children(op, av):
                inner = self._characters(child, flags)
                if inner is None:
                    return None
                found |= inner
        return found

    def _single_characters(self, items, flags: int) -> frozenset:
        """The characters c for which items can match the one-character text c."""
        found = frozenset()
        for index, (op, av) in enumerate(items):
            others = items[:index] + items[index + 1:]
            first, nullable = self._sets.sequence(others, flags)
            if first is not None and nullable:
                found |= self._single_characters_of(op, av, flags)
        return found

    def _single_characters_of(self, op, av, flags: int) -> frozenset:
        if op in SINGLE_CHARACTER_OPS:
            return self._sets.chars(op, av, flags)
        if op in (C.MAX_REPEAT, C.MIN_REPEAT) and av[0] <= 1 <= av[1]:
            return self._single_characters(av[2], flags)
        if op is C.SUBPATTERN:
            return self._single_characters(av[3], flags)
        if op is C.BRANCH:
            return frozenset().union(*(self._single_characters(alt, flags) for alt in av[1]))
        return frozenset()

    def _optional_run(self, node):
        """(?:X+)? -> X*, for one character class X.

        Exact: both try X's counts from the longest down to one and then
        none, the same attempts in the same order, and neither holds a group.
        """
        op, av = node
        if op is not C.MAX_REPEAT or av[:2] != (0, 1) or len(av[2]) != 1:
            return node
        (inner,) = av[2]
        if not (inner[0] is C.MAX_REPEAT and inner[1][:2] == (1, C.MAXREPEAT)
                and is_single_character(inner[1][2])):
            return node
        star = (C.MAX_REPEAT, (0, C.MAXREPEAT, inner[1][2]))
        self._record("optional run", [node], [star], "both try every count, longest first")
        return star

    def _one_round(self, node, flags: int) -> list | None:
        r"""(C{a,} X)+ -> C{a,} X, and the same for (X C{a,})+ and (C{a,})+
        with a >= 1, for one character class C and one X inside C; a loop
        that may run no round becomes optional instead: (.+\.)* ->
        (.+\.)?. The nodes that replace the loop, or None.

        Exact. One round already ends wherever several rounds can: k rounds
        consume a stretch of characters that are all in C and end the way
        one round ends (on an X, or anywhere), only with fewer ends near the
        start. Greedy matching tries one round's ends from the furthest
        down; before going on from an end e, the loop tries more rounds,
        which only end beyond e, at ends already tried with the same
        continuation, so they fail the same way. What follows the loop is
        therefore first tried at each end through one round, in the same
        order as with one round, and the first match, the span and the
        group (which held that one round) are the same. No round is empty,
        and a loop with a group that a backreference reads, which could see
        what the group held on the way, is left alone.
        """
        op, av = node
        if op is not C.MAX_REPEAT or av[1] != C.MAXREPEAT or av[0] > 1:
            return None
        if groups_in(av[2]) & self._referenced:
            return None
        low, _, body = av
        group = body[0] if len(body) == 1 and body[0][0] is C.SUBPATTERN else None
        if group is not None and (group[1][1] or group[1][2]):
            return None
        if not self._covers_its_rounds(group[1][3] if group else body, flags):
            return None
        rounds = [group] if group else body
        replacement = rounds if low == 1 else [(C.MAX_REPEAT, (0, 1, rounds))]
        self._record("one round", [node], replacement,
                     "one round ends wherever several rounds can, and is tried first")
        return replacement

    def _covers_its_rounds(self, items, flags: int) -> bool:
        """items are C{a,}, C{a,} X or X C{a,}, as in _one_round; the run may
        sit in a group of its own ((?:(.+)@)*), which then holds the run of
        the one round, as it held the last round's."""
        runs = [index for index, node in enumerate(items) if _run_in(node) is not None]
        if len(runs) != 1 or len(items) > 2:
            return False
        run = _run_in(items[runs[0]])
        others = items[:runs[0]] + items[runs[0] + 1:]
        if not others:
            return run[1][0] >= 1   # (C*)+ may end on an empty round
        (other,) = others
        if other[0] not in SINGLE_CHARACTER_OPS:
            return False
        return self._sets.chars(*other, flags) <= self._sets.chars(*run[1][2][0], flags)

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
        return is_open_single_repeat(body[0]) and body[0][1][0] == 1

    def _absorbing(self, first, second, flags: int):
        r"""X{a,} for X{a,} Y{0,d} or Y{0,d} X{a,}, both greedy, one class
        each, Y's inside X's; None otherwise. ([^>]*s* -> [^>]*.)

        Exact. Y can only take characters of X's run, so every end is an end
        X{a,} reaches alone. Over the counts tried, from the longest down,
        each attempt that ends where an earlier one ended meets the same
        continuation and fails the same way, and the first attempt at each
        end comes in the order X{a,} alone tries them: the run's end, then
        one less, down to a characters. Neither holds a group, so the first
        match and every span are the same.
        """
        for run, optional in ((first, second), (second, first)):
            if run[0] is not C.MAX_REPEAT or optional[0] is not C.MAX_REPEAT:
                continue
            if run[1][1] != C.MAXREPEAT or optional[1][0] != 0:
                continue
            if not (is_single_character(run[1][2]) and is_single_character(optional[1][2])):
                continue
            if run[1][2] == optional[1][2]:
                continue   # one class: adjacent repeats merge (_merge)
            if self._sets.chars(*optional[1][2][0], flags) <= self._sets.chars(*run[1][2][0], flags):
                return run
        return None

    @staticmethod
    def _mergeable(first, second) -> bool:
        """Neighbours X{a,b} X{c,d} of one class X, at least one a repeat
        (a lone X counts as X{1,1}; two lone ones are left as written)."""
        counts = (repeat_counts(first), repeat_counts(second))
        if None in counts or counts[0][2] != counts[1][2]:
            return False
        if first[0] is not C.MAX_REPEAT and second[0] is not C.MAX_REPEAT:
            return False
        (low1, high1, _), (low2, high2, _) = counts
        bounded = C.MAXREPEAT not in (high1, high2)
        return low1 + low2 < C.MAXREPEAT and not (bounded and high1 + high2 >= C.MAXREPEAT)

    def _merge(self, first, second):
        r"""X{a,b}X{c,d} -> X{a+c,b+d}, e.g. \s\s* -> \s+.

        Exact: greedy tries the totals of the two counts from the longest
        down; any split it revisits has a total already tried, ends at the
        same place and fails the same way, so the first total that works is
        the same as for one repeat. X holds no group, so no span can differ.
        """
        (low1, high1, body), (low2, high2, _) = repeat_counts(first), repeat_counts(second)
        high = C.MAXREPEAT if C.MAXREPEAT in (high1, high2) else high1 + high2
        merged = (C.MAX_REPEAT, (low1 + low2, high, body))
        self._record("adjacent repeats", [first, second], [merged],
                     "two repeats of one class match what one repeat of both counts does")
        return merged
