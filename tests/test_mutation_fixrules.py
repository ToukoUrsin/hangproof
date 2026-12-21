"""Fix-rule behaviour that the freeze mutation run (bench/mutation.py) showed no test pinned.

Each test kills a mutant of hangproof/fix/ that survived the quick tier: the
comment above it names the line and the change. Most call one rule on a
small pattern; the verifier's bookkeeping is driven by a stand-in child, so
nothing here times a real hang.
"""
import inspect
import re
import unittest
from unittest import mock

from hangproof import fix as fix_module
from hangproof.fix import suggest
from hangproof.fix.rules import (alternation_rewrite, atomic_rewrites, collapse_rewrite,
                                 possessive_rewrite, search_start_rewrite)
from hangproof.fix.verify import CALL_SHAPES, ORIGINAL_TIMEOUTS_ALLOWED, Verifier, _shapes_note
from hangproof.fix.writer import write_pattern
from hangproof.model import EXPONENTIAL, Pump
from hangproof.prove import MatchRun
from hangproof.sre_tree import parse_tree


def rewritten(rule, pattern, *args, flags=0):
    """The pattern text a rule produces, or None when it does not apply."""
    tree = parse_tree(pattern, flags)
    rewrite = rule(tree, *args)
    return None if rewrite is None else write_pattern(rewrite.items, tree)


def rules_applied(rule, pattern, flags=0):
    """The names of the steps a rule takes on pattern (none when it does not apply)."""
    rewrite = rule(parse_tree(pattern, flags))
    return [] if rewrite is None else [step.rule for step in rewrite.steps]


class SuggestDefaultsTest(unittest.TestCase):
    # fix/__init__.py:77, suggest(samples=5000 -> 4999): suggest is search()
    # with its .fix taken, so every default it passes on must be search's own.
    def test_suggest_passes_search_its_own_defaults(self):
        defaults = [parameter.default for parameter in
                    inspect.signature(fix_module.search).parameters.values()][4:]
        with mock.patch.object(fix_module, "search") as search:
            suggest("a", 0, "match", ())
        self.assertEqual(list(search.call_args.args[4:]), defaults)


class AlternationGroupFlagsTest(unittest.TestCase):
    # rules/alternation.py:235 (_unwrapped), "not body[0][1][2]" -> "[1][1]":
    # a group that only removes a flag must not be opened up, or the rebuilt
    # body loses the flag ((?-i:a) would become a case-insensitive (?:a)).
    def test_a_loop_body_in_a_group_that_removes_a_flag_is_left_alone(self):
        self.assertEqual(rewritten(alternation_rewrite, r"(?:a|aa)*b", flags=re.I), "a*b")
        self.assertIsNone(rewritten(alternation_rewrite, r"(?-i:a|aa)*b", flags=re.I))


class AtomicProvenShapeTest(unittest.TestCase):
    """rules/atomic.py:108 (_one_way_to_go_on), where a body that is one plain
    group is looked into: "len(body) == 1" -> "== 2", and each index of
    "body[0][1][1]" / "body[0][1][2]" moved from 1 to 2."""

    def exact(self, pattern):
        (rewrite,) = atomic_rewrites(parse_tree(pattern, 0))
        return rewrite.steps[0].exact

    def test_a_run_and_a_part_in_one_plain_group_are_the_proven_shape(self):
        self.assertTrue(self.exact(r"(?:a+\s?)*"))
        self.assertTrue(self.exact(r"(a+\s?)*"))   # a capturing group is looked into too

    def test_a_group_that_adds_a_flag_is_not_looked_into(self):
        self.assertFalse(self.exact(r"(?i:a+\s?)*"))

    def test_a_group_with_something_after_it_is_not_the_run_and_part_shape(self):
        # The body is the group and "!": two parts, neither of them a run.
        self.assertFalse(self.exact(r"(?:(\w+\s?)!)*"))


class AtomicNestedLoopTest(unittest.TestCase):
    # rules/atomic.py:175 (_follow_at), dropping "body_first, _ = sets.sequence(av[2], flags)":
    # a round of an inner loop is followed by the next round of the outer one.
    def test_an_inner_loop_is_followed_by_the_outer_loops_next_round(self):
        def befores(pattern):
            return [rewrite.steps[0].before for rewrite in atomic_rewrites(parse_tree(pattern, 0))]
        # The outer round starts with x, which no inner round can end with:
        # the inner loop gets its own candidate.
        self.assertEqual(befores(r"(?:x(?:a|ab)*)*"),
                         [r"(?:x(?:a(?:|b))*)*", r"(?:a(?:|b))*"])
        # It starts with b, which an inner round can end with: only the outer loop.
        self.assertEqual(befores(r"(?:b(?:a|ab)*)*"), [r"(?:b(?:a(?:|b))*)*"])


class CollapseAbsorbTest(unittest.TestCase):
    # rules/collapse.py:81, "rebuilt[-1] = absorbing" -> "rebuilt[-0]": the
    # absorbing run replaces the node just before the optional run, not the first one.
    def test_an_absorbed_run_after_other_nodes_replaces_its_neighbour(self):
        self.assertEqual(rewritten(collapse_rewrite, r"x[^>]*s*"), r"x[^>]*")


class CollapseHoistTest(unittest.TestCase):
    # rules/collapse.py:323 (_hoist), "body[0] != body[-1]" -> "body[-0]":
    # the star is hoisted only when the body also ends with it.
    def test_a_body_that_does_not_end_with_its_leading_star_is_not_hoisted(self):
        self.assertEqual(rules_applied(collapse_rewrite, r"(?:a*ba*)+"), ["hoist"])
        # a*(?:ba*c)+ would miss "abacaabc", where the second round starts with a.
        self.assertNotIn("hoist", rules_applied(collapse_rewrite, r"(?:a*ba*c)+"))


class CollapseOneClassLoopTest(unittest.TestCase):
    """rules/collapse.py:_one_class_loop and its helpers."""

    # collapse.py:406 (_characters), "av[1] or av[2]" -> "av[1] or av[3]": an
    # (empty) group that removes a flag is a flag change, which the rule
    # does not reason about.
    def test_a_body_with_a_group_that_removes_a_flag_is_left_alone(self):
        self.assertNotIn("one-class loop",
                         rules_applied(collapse_rewrite, r"(?:a(?-i:))*b", flags=re.I))

    # collapse.py:430 (_single_characters_of), "av[0] <= 1 <= av[1]" with the
    # 1 -> 2, or av[1] -> av[2] (a list, so the comparison raises).
    def test_a_repeat_that_can_run_once_matches_one_character_alone(self):
        self.assertEqual(rewritten(collapse_rewrite, r"(?:[ab]+|a)*c"), r"[ab]*c")

    def test_a_repeat_of_at_least_two_rounds_never_matches_one_character(self):
        # b alone is no round of (?:[ab]{2,}|a), so [ab]* would change the meaning.
        self.assertNotIn("one-class loop", rules_applied(collapse_rewrite, r"(?:[ab]{2,}|a)*c"))


class CollapseRepeatableGroupTest(unittest.TestCase):
    # rules/collapse.py:516 (_is_repeatable_group), "or" -> "and": a group
    # with more than its run in it is no (X+) that (X+)+ may become.
    def test_a_group_with_more_than_one_run_is_not_unnested(self):
        self.assertEqual(rewritten(collapse_rewrite, r"(a+)+b"), "(a+)b")
        # (a+b) alone would miss "abab".
        self.assertNotIn("nested repeat", rules_applied(collapse_rewrite, r"(a+b)+c"))


class PossessiveOneWayRegionTest(unittest.TestCase):
    # rules/possessive.py:161 (_one_way_region), combinations(alternatives, 2) -> 3:
    # every pair of alternatives is compared, also when there are only two.
    def test_alternatives_that_can_match_at_one_place_are_not_one_way(self):
        # [ab] and a[bc] both start on "a": (?:...)++d would miss "acd".
        self.assertIsNone(rewritten(possessive_rewrite, r"(?:[ab]|a[bc])+d"))
        self.assertIsNone(rewritten(possessive_rewrite, r"(?:[ab]|a[bc]|b[cd])+e"))


class PossessiveRunAlternativesTest(unittest.TestCase):
    """rules/possessive.py:198 (_possessive_run_alternatives), each index of
    "group[1][1] or group[1][2]" moved from 1 to 2."""

    def test_a_run_alternative_inside_a_plain_group_becomes_possessive(self):
        self.assertEqual(rewritten(possessive_rewrite, r"(?:[^\]]+|\]x)*\]"), r"(?:[^\]]++|\]x)*\]")
        self.assertEqual(rewritten(possessive_rewrite, r"([^\]]+|\]x)*\]"),
                         r"((?:[^\]]++|\]x))*\]")

    def test_a_group_that_adds_a_flag_is_left_alone(self):
        # The rule compares characters under the loop's flags, not the group's.
        self.assertIsNone(rewritten(possessive_rewrite, r"(?i:[^\]]+|\]x)*\]"))


class SearchStartTest(unittest.TestCase):
    """rules/search_start.py, the guards put before a leading repeat under re.search."""

    # search_start.py:139 (_short_rounds), "body[0][0] is C.SUBPATTERN" ->
    # "body[0][-1]", and :146, "av[0]" -> "av[-1]": a plain group around the
    # loop body is looked into, and each round count comes from the repeat.
    def test_the_rounds_of_a_body_in_a_capturing_group_are_guarded(self):
        self.assertEqual(rewritten(search_start_rewrite, r"(\w+\s?)*;", "search"),
                         r"(?<!\w)(?<!\w\s)(\w+\s?)*;")

    # search_start.py:192 (_runs_first), "av[0] >= 1" -> ">= 2": a bounded
    # repeat that runs at least once starts every match with its first round.
    def test_a_bounded_repeat_that_runs_at_least_once_gets_a_guard(self):
        self.assertEqual(rewritten(search_start_rewrite, r"(\s*x){1,5}", "search"),
                         r"(?<!\s)(\s*x){1,5}")

    # search_start.py:245 (_one_character_round), "body[1:]" -> "body[0:]",
    # and :248, the lookbehind's -1 -> 0 (a lookahead): after the run X+,
    # parts that can match nothing make one X a whole round.
    def test_a_run_with_only_optional_parts_after_it_is_guarded_by_a_lookbehind(self):
        self.assertEqual(rewritten(search_start_rewrite, r"(\w+(?:\s\s)?)*;", "search"),
                         r"(?<!\w)(\w+(?:\s\s)?)*;")


class StandInChild:
    """Answers like ChildMatcher.run, without a process: the original pattern
    times out on every text in slow, everything else is "no match" at once."""

    def __init__(self, original, slow):
        self.original, self.slow = original, set(slow)
        self.texts_run = []

    def run(self, pattern, flags, method, texts, timeout_s, stop_at_timeout=False,
            deadline=None, cpu_limit_s=None):
        runs = []
        for text in texts:
            self.texts_run.append(text)
            if pattern == self.original and text in self.slow:
                runs.append(MatchRun(timeout_s, None, timed_out=True))
                if stop_at_timeout:
                    break
            else:
                runs.append(MatchRun(0.0, None, cpu_seconds=0.0))
        return runs


def stand_in_verifier(child):
    return Verifier("a+b", 0, "match", (Pump(EXPONENTIAL, None, "", "a", "!", "test"),),
                    1, 0, 200, child)


class VerifierBookkeepingTest(unittest.TestCase):
    # verify.py:460 (_old), "batch[-1].timed_out" -> "batch[-2]": the
    # timeout that ends a batch is its last run, and counts toward the cap.
    def test_after_the_allowed_timeouts_the_rest_is_left_unanswered_unrun(self):
        # Same length throughout, so the shortest-first order keeps this one.
        texts = [f"{kind}{index:02d}" for index in range(25) for kind in "fs"]
        slow = [text for text in texts if text.startswith("s")]
        child = StandInChild("a+b", slow)
        runs = stand_in_verifier(child)._old(texts, "match")
        cut = texts.index(slow[ORIGINAL_TIMEOUTS_ALLOWED - 1]) + 1
        self.assertEqual(child.texts_run, texts[:cut])
        self.assertFalse(any(run.answered for run in runs[cut:]))

    # verify.py:133 (_Tally.__init__), "self.unanswered = 0" -> "-1".
    def test_a_tally_counts_each_text_the_original_did_not_answer(self):
        texts = [f"t{index}" for index in range(10)]
        child = StandInChild("a+b", texts[-3:])
        tally = stand_in_verifier(child)._tally("a++b", texts, "match", True)
        self.assertEqual((tally.unanswered, tally.agreed), (3, 7))
        self.assertIn("on 3 of 10 test strings", tally.shortfall(0))


class ShapesNoteTest(unittest.TestCase):
    # verify.py:537 (_shapes_note), "if not missing" negated.
    def test_a_rewrite_that_holds_for_every_call_says_nothing_more(self):
        self.assertEqual(_shapes_note(tuple(CALL_SHAPES)), "")

    def test_a_rewrite_that_holds_for_some_calls_names_the_others(self):
        note = _shapes_note(("match",))
        self.assertTrue(note.startswith("; same results only for "), note)
        self.assertIn("not a drop-in for", note)


if __name__ == "__main__":
    unittest.main()
