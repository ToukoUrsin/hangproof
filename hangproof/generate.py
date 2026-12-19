"""A seeded generator of test strings, shaped by a pattern's parse tree.

The fixer proves a rewrite equivalent by running the old and the new pattern
on many strings and comparing the answers. Uniformly random strings almost
never match a real pattern, so they would only ever compare "no match" with
"no match". These strings come from the pattern's own parse tree instead:
random walks of the tree (strings the pattern should match) and near misses
one edit away from them, which is where a rewrite that changes meaning shows
it. Every choice is drawn from one random.Random(seed), so a reported
disagreement can be reproduced exactly.

The tree is CPython's own, in sre_tree's plain form, so we walk exactly what
the matcher runs, and every character is chosen with the engine's own
character tests.
"""
from __future__ import annotations

import random
from re import _constants as C

from .model import Pump
from .sre_tree import (REPEATS, SINGLE_CHARACTER_OPS, Tree, accepts, parse_tree, sample_alphabet,
                       scoped_flags)

# Repeats run to their minimum plus at most this many extra rounds, which
# keeps walks short: on an exponential pattern a near miss of length n can
# cost the old pattern 2**n steps, and the comparison runs thousands of them.
MAX_EXTRA_REPEATS = 3
MAX_WALK_CHARS = 2_000
SMALL_ATTACK_PUMPS = 8
ATTEMPTS_PER_STRING = 20
# One attempt in this many joins two walks instead of editing one.
JOIN_EVERY = 10


# --- the generator ----------------------------------------------------------

class _DeadEnd(Exception):
    """This walk cannot finish: an empty class, an unset backreference, or too long."""


class StringGenerator:
    """Random strings shaped by one parse tree, reproducible from a seed."""

    def __init__(self, tree: Tree, seed: int | str = 0):
        self._tree = tree
        self._rng = random.Random(seed)
        self._alphabet = sample_alphabet(tree)
        self._accepted: dict = {}

    def matching(self) -> str | None:
        """One random walk of the tree: a string the pattern should match.

        Zero-width tests (anchors, lookarounds, \\b) emit nothing and are not
        enforced, so on patterns that use them a walk can miss; None means the
        walk hit a dead end (an empty class, an unset backreference, or more
        than MAX_WALK_CHARS characters).
        """
        out: list[str] = []
        try:
            self._walk(self._tree.items, self._tree.flags, out, {})
        except _DeadEnd:
            return None
        return "".join(out)

    def near_miss(self, text: str, pumps: tuple[Pump, ...] = ()) -> str:
        """text after one random edit: drop, insert or replace a character,
        cut the end off, or append the character that makes an attack fail."""
        mutate = self._rng.choice(self._MUTATIONS)
        return mutate(self, text, pumps)

    def sample(self, count: int, pumps: tuple[Pump, ...] = ()) -> list[str]:
        """Up to count distinct strings: the empty string, each attack at small
        sizes (with and without its final character), then walks and near
        misses in turn, and now and then two walks joined. A near miss is
        one edit away from a walk or from an earlier string, so edits chain:
        a pattern with few matching strings (^(a|a)*$ has four short ones)
        still yields thousands of distinct strings around them. Joined walks
        put one match right after another, which is where finditer, findall
        and searches from a later position can tell two patterns apart even
        when single calls agree. Fewer come back when all of that runs dry."""
        found = dict.fromkeys([""])
        for pump in pumps:
            for n in range(SMALL_ATTACK_PUMPS):
                found.setdefault(pump.attack(n))
                found.setdefault(pump.prefix + pump.pump * n)
        walks: list[str] = []
        seen = list(found)
        for attempt in range(count * ATTEMPTS_PER_STRING):
            if len(found) >= count:
                break
            if attempt % 2 == 0:
                text = self.matching()
                if text is None:
                    continue
                walks.append(text)
            elif attempt % JOIN_EVERY == 1 and walks:
                text = self._rng.choice(walks) + self._rng.choice(walks)
            else:
                text = self.near_miss(self._base(walks, seen), pumps)
            if text not in found:
                found[text] = None
                seen.append(text)
        return list(found)[:count]

    def _base(self, walks: list[str], seen: list[str]) -> str:
        """What the next near miss edits: a walk or any earlier string, evenly."""
        if walks and self._rng.random() < 0.5:
            return self._rng.choice(walks)
        return self._rng.choice(seen)

    def _walk(self, items, flags: int, out: list[str], captured: dict) -> None:
        for op, av in items:
            self._walk_node(op, av, flags, out, captured)
            if len(out) > MAX_WALK_CHARS:
                raise _DeadEnd

    def _walk_node(self, op, av, flags: int, out: list[str], captured: dict) -> None:
        if op is C.LITERAL:
            out.append(self._literal(av, flags))
        elif op in SINGLE_CHARACTER_OPS:
            out.append(self._pick(op, av, flags))
        elif op is C.BRANCH:
            self._walk(self._rng.choice(av[1]), flags, out, captured)
        elif op is C.SUBPATTERN:
            start = len(out)
            self._walk(av[3], scoped_flags(flags, av), out, captured)
            if av[0] is not None:
                captured[av[0]] = "".join(out[start:])
        elif op in REPEATS:
            self._walk_repeat(av, flags, out, captured)
        elif op is C.ATOMIC_GROUP:
            self._walk(av, flags, out, captured)
        elif op is C.GROUPREF:
            if av not in captured:
                raise _DeadEnd  # sre fails a backreference to a group that did not take part
            out.extend(captured[av])
        elif op is C.GROUPREF_EXISTS:
            group, yes, no = av
            self._walk(yes if group in captured else (no or []), flags, out, captured)
        elif op not in (C.AT, C.ASSERT, C.ASSERT_NOT):
            raise _DeadEnd

    def _walk_repeat(self, av, flags: int, out: list[str], captured: dict) -> None:
        low, high, body = av
        if low > MAX_WALK_CHARS:
            raise _DeadEnd
        rounds = self._rng.randint(low, min(high, low + MAX_EXTRA_REPEATS))
        for _ in range(rounds):
            self._walk(body, flags, out, captured)

    def _literal(self, code: int, flags: int) -> str:
        ch = chr(code)
        # Swapping case only for ASCII letters: their case pairs are the only
        # ones guaranteed to match each other under every flag combination.
        if flags & C.SRE_FLAG_IGNORECASE and ch.isascii() and ch.isalpha() and self._rng.random() < 0.5:
            return ch.swapcase()
        return ch

    def _pick(self, op, av, flags: int) -> str:
        relevant = flags & (C.SRE_FLAG_IGNORECASE | C.SRE_FLAG_DOTALL | C.SRE_FLAG_ASCII)
        key = (op, tuple(av) if op is C.IN else av, relevant)
        if key not in self._accepted:
            self._accepted[key] = [ch for ch in self._alphabet if accepts(op, av, flags, ch)]
        choices = self._accepted[key]
        if not choices:
            raise _DeadEnd
        return self._rng.choice(choices)

    def _drop(self, text: str, pumps) -> str:
        if not text:
            return self._insert(text, pumps)
        index = self._rng.randrange(len(text))
        return text[:index] + text[index + 1:]

    def _insert(self, text: str, pumps) -> str:
        index = self._rng.randrange(len(text) + 1)
        return text[:index] + self._rng.choice(self._alphabet) + text[index:]

    def _replace(self, text: str, pumps) -> str:
        if not text:
            return self._insert(text, pumps)
        index = self._rng.randrange(len(text))
        return text[:index] + self._rng.choice(self._alphabet) + text[index + 1:]

    def _truncate(self, text: str, pumps) -> str:
        if not text:
            return self._insert(text, pumps)
        return text[:self._rng.randrange(len(text))]

    def _append_killer(self, text: str, pumps) -> str:
        killers = [pump.suffix for pump in pumps if pump.suffix] or self._alphabet
        return text + self._rng.choice(killers)

    _MUTATIONS = (_drop, _insert, _replace, _truncate, _append_killer)


def sample(pattern: str, flags: int = 0, count: int = 1000, seed: int | str = 0,
           pumps: tuple[Pump, ...] = ()) -> list[str]:
    """Up to count distinct test strings for pattern; see StringGenerator.sample."""
    return StringGenerator(parse_tree(pattern, flags), seed).sample(count, tuple(pumps))
