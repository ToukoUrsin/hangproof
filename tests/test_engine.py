"""Behaviour of the static engine: syntax.parse, nfa.build and ambiguity.analyse.

Each test is named after the behaviour it proves. Expected verdicts were
checked against CPython's re itself.

Tests that time re are written to hold on a slow or busy machine: they compare
two input sizes (never an absolute time, except as a generous upper bound),
grow the input until the smaller run takes ~50 ms so that timer noise and
linear start-up costs are small, take the fastest of three runs (a busy
machine only ever adds time), and ask for a growth ratio well clear of linear.
"""
import _sre
import builtins
import itertools
import math
import os
import random
import re
import subprocess
import sys
import time
import unittest
from re import _casefix, _parser
from re import _constants as sre
from unittest import mock

from hangproof import ambiguity, syntax
from hangproof.ambiguity import (BUDGET_EXCEEDED, DEFAULT_WORK_LIMIT, TIME_SAFETY_NET, Analysis,
                                  _PumpFinder, analyse)
from hangproof.api import check
from hangproof.attacks import AttackBuilder
from hangproof.budget import Budget, BudgetExceeded
from hangproof.graphs import components
from hangproof.model import FINITE, Verdict
from hangproof.nfa import LOOKAHEAD, REPEAT_EXPANSION_LIMIT, START, TOP_SCOPE, LookGate, build
from hangproof.notes import Notes
from hangproof.paths import FREE, MAX_GATE_SETS, Paths, gated, possible
from hangproof.prove import ChildMatcher
from hangproof.syntax import InvalidPattern, _compiled, case_variants, parse, render
from hangproof.views import View

MEASURABLE_S = 0.01           # a CPU time far enough above timer noise to compare
GROWTH_TARGET_S = 0.05        # the smaller input must take this long before sizes are compared
MAX_ATTACK_CHARS = 400_000    # an attack still fast at this length does not hang
# Upper bound on the CPU time of an analysis that takes milliseconds on a
# normal machine. CPU time (time.process_time; analyse() runs in-process),
# not wall time: on a busy laptop the wall clock also counts other programs.
SLOWEST_EXPECTED_S = 3.0
# An analysis that runs into its work limit spends a fixed number of units,
# about a second of CPU on a 2.6 GHz core and several on a slow one; what must
# hold is that the work limit, not the CPU-time safety net, ends it.
WORK_LIMIT_CPU_S = ambiguity.TIME_SAFETY_NET_S
ATTACK_TIMEOUT_S = 10.0       # a run of re on an attack string is killed after this long

CLOUDFLARE_2019 = (r"(?:(?:\"|'|\]|\}|\\|\d|(?:nan|infinity|true|false|null|undefined|symbol|math)|"
                   + chr(96) + r"|\-|\+)+[)]*;?((?:\s|-|~|!|{}|\|\||\+)*.*(?:.*=.*)))")


# Every re call on an attack string runs in a child process that is killed
# after ATTACK_TIMEOUT_S: an attack can hang re, and a hang inside the test
# process could not be stopped. One child serves every call of the module.
_MATCHER = ChildMatcher()


def tearDownModule():
    _MATCHER.close()


def _in_child(pattern, flags, mode, subject):
    """re.<mode>(pattern, subject, flags) in the killable child: a MatchRun."""
    return _MATCHER.time(pattern, flags, mode, subject, ATTACK_TIMEOUT_S)


def _best_time(pattern, flags, mode, subject, runs=3):
    """The fastest of a few runs: noise from a busy machine only ever adds time.
    A run killed at the timeout is the time (a lower bound) and ends the series."""
    times = []
    for _ in range(runs):
        run = _in_child(pattern, flags, mode, subject)
        times.append(run.cost)   # CPU time: other programs on the machine add nothing
        if run.timed_out:
            return run.cost
    return min(times)


def _growth(pattern, flags, mode, pump):
    """(seconds at the larger size, how many times slower than the smaller).

    Polynomial pumps are compared at n and 2n (quadratic: x4, linear: x2);
    exponential ones at n and n + 2 (x2.6 even for the slowest base, the
    golden ratio of (a|aa)*). n grows until the smaller input takes
    GROWTH_TARGET_S, so that both timings are far above timer noise. An
    input that already runs into the timeout hangs: infinite growth."""
    step = (lambda n: n + 2) if pump.kind == "exponential" else (lambda n: 2 * n)
    n = 1
    while True:
        run = _in_child(pattern, flags, mode, pump.attack(n))
        if run.timed_out:
            return run.cost, math.inf
        if run.cost >= GROWTH_TARGET_S or len(pump.attack(step(n))) > MAX_ATTACK_CHARS:
            break
        n = step(n)
    small = _best_time(pattern, flags, mode, pump.attack(n))
    large = _best_time(pattern, flags, mode, pump.attack(step(n)))
    return large, large / max(small, 1e-9)


class EngineCase(unittest.TestCase):
    """Assertions phrased as verdicts, so a failure says what was expected."""

    def assertAttackGrows(self, pattern, flags, mode, pump):
        """The attack really slows CPython's re down faster than the input grows."""
        large, ratio = _growth(pattern, flags, mode, pump)
        # Only far enough above timer noise for the ratio to mean something: a
        # fast CPU can stay under GROWTH_TARGET_S up to MAX_ATTACK_CHARS (E2B
        # measured 0.090 s for a quadratic whose growth was plain), and the
        # ratio, not an absolute time, says whether it grows.
        self.assertGreater(large, MEASURABLE_S,
                           f"{pump} stays too fast to measure up to {MAX_ATTACK_CHARS:,} chars")
        self.assertGreater(ratio, 1.8 if pump.kind == "exponential" else 2.5,
                           f"{pump} grows only x{ratio:.2f} per step, which is linear")

    def assertExponential(self, pattern, flags=0, mode="search"):
        result = analyse(pattern, flags, mode)
        self.assertTrue(result.pumps, f"{pattern!r} ({mode}): no pump found; notes: {result.notes}")
        self.assertEqual(result.pumps[0].kind, "exponential", f"{pattern!r}: {result.pumps[0]}")
        return result

    def assertPolynomial(self, pattern, degree, flags=0, mode="search"):
        result = analyse(pattern, flags, mode)
        self.assertTrue(result.pumps, f"{pattern!r} ({mode}): no pump found; notes: {result.notes}")
        top = result.pumps[0]
        self.assertEqual((top.kind, top.degree), ("polynomial", degree), f"{pattern!r}: {top}")
        return result

    def assertSafe(self, pattern, flags=0, mode="search"):
        result = analyse(pattern, flags, mode)
        self.assertEqual(result.pumps, (), f"{pattern!r} ({mode}) should be safe")
        self.assertEqual(result.unsupported, (), f"{pattern!r} ({mode}) should be fully analysed")
        self.assertTrue(result.safe)
        return result

    def assertAttackFails(self, pattern, pump, flags=0, mode="search", repeats=6):
        """The suffix must make the real matcher fail, or it would not backtrack."""
        attack = pump.attack(repeats)
        run = _in_child(pattern, flags, mode, attack)
        self.assertFalse(run.timed_out, f"{pattern!r} did not finish on {attack!r}")
        self.assertIsNone(run.regs, f"{pattern!r} matched its own attack {attack!r}")


class ExponentialTest(EngineCase):
    def test_nested_plus_with_end_anchor_is_exponential(self):
        result = self.assertExponential(r"^(a+)+$")
        self.assertEqual(result.pumps[0].pump, "a")
        self.assertIsNone(result.pumps[0].degree)

    def test_duplicate_alternatives_are_exponential_after_prefix_factoring(self):
        # re._parser turns (a|a) into a(?:|): the ambiguity is in empty paths.
        self.assertIn("(?:|)", render(parse(r"(a|a)*$").root))
        self.assertExponential(r"(a|a)*$", mode="match")

    def test_words_with_optional_space_are_exponential(self):
        self.assertExponential(r"^(\w+\s?)*$")

    def test_overlapping_alternatives_of_different_length_are_exponential(self):
        self.assertExponential(r"^(a|aa)*$")

    def test_star_of_star_is_exponential(self):
        self.assertExponential(r"^(a*)*$")

    def test_exponential_attack_suffix_makes_re_fail(self):
        pattern = r"^(\w+\s?)*$"
        self.assertAttackFails(pattern, analyse(pattern).pumps[0])

    def test_exponential_pump_hangs_the_real_matcher(self):
        self.assertAttackGrows(r"^(a+)+$", 0, "search", analyse(r"^(a+)+$").pumps[0])

    def test_cloudflare_waf_regex_of_2019_is_flagged(self):
        result = analyse(CLOUDFLARE_2019)
        self.assertTrue(result.pumps)
        self.assertAttackFails(CLOUDFLARE_2019, result.pumps[0])


class PolynomialTest(EngineCase):
    def test_digits_before_a_literal_backslash_are_quadratic_and_proven(self):
        # found by the measured sweep: \d+ then a literal backslash and "s"
        result = self.assertPolynomial(r"\d+\\s", 2)
        self.assertAttackFails(r"\d+\\s", result.pumps[0])
        proof = check(r"\d+\\s", 0, "search", prove=True, fix=False)
        self.assertIs(proof.verdict, Verdict.HANGS_PROVEN, proof.notes)

    def test_trailing_whitespace_is_quadratic_under_search(self):
        result = self.assertPolynomial(r"\s+$", 2)
        self.assertEqual(result.pumps[0].pump, " ")
        self.assertEqual(result.pumps[0].where, r"re.search retrying at every start position, then \s+")

    def test_three_dot_stars_are_cubic_under_match(self):
        self.assertPolynomial(r".*a.*b.*c", 3, mode="match")

    def test_search_adds_one_degree_to_dot_stars(self):
        self.assertPolynomial(r".*a.*b.*c", 4)

    def test_three_adjacent_stars_are_cubic(self):
        self.assertPolynomial(r"^a*a*a*$", 3, mode="match")

    def test_two_adjacent_digit_runs_are_quadratic(self):
        self.assertPolynomial(r"^\d+\d+$", 2, mode="match")

    def test_unanchored_plus_before_missing_literal_is_quadratic_under_search(self):
        self.assertPolynomial(r"a+b", 2)

    def test_steepest_chain_wins_over_a_shallower_one(self):
        # \d*\d* links two loops with "0", a*a*a* three with "a": keep the cubic one
        result = self.assertPolynomial(r"^(?:\d*\d*x|a*a*a*y)$", 3, mode="match")
        self.assertEqual(result.pumps[0].pump, "a")

    def test_polynomial_attack_suffix_makes_re_fail(self):
        pump = analyse(r"\s+$").pumps[0]
        self.assertAttackFails(r"\s+$", pump)


class SafeTest(EngineCase):
    def test_single_char_alternatives_are_merged_into_one_class(self):
        self.assertIn(r"[\d\w]", render(parse(r"^(\d|\w)+$").root))
        self.assertSafe(r"^(\d|\w)+$")

    def test_merged_class_really_runs_fast(self):
        run = _in_child(r"^(\d|\w)+$", 0, "search", "1" * 5000 + "!")
        self.assertLess(run.cost, SLOWEST_EXPECTED_S)

    def test_plus_then_literal_is_safe_under_match(self):
        self.assertSafe(r"a+b", mode="match")

    def test_literal_is_safe(self):
        self.assertSafe("abc")

    def test_iso_date_is_safe(self):
        self.assertSafe(r"^\d{4}-\d{2}-\d{2}$")

    def test_anchored_plus_is_safe_under_search(self):
        self.assertSafe(r"^a+$")

    def test_disjoint_alternatives_in_a_loop_are_safe(self):
        self.assertSafe(r"^(ab|cd)*$")

    def test_trailing_whitespace_is_linear_under_match(self):
        self.assertSafe(r"\s+$", mode="match")

    def test_empty_pattern_is_safe(self):
        self.assertSafe("")

    def test_safe_result_has_no_pumps_and_says_so(self):
        result = self.assertSafe("^x+y")
        self.assertIsInstance(result, Analysis)


class ModeTest(EngineCase):
    def test_match_ends_early_when_nothing_follows_the_loop(self):
        # (a+)+ alone succeeds as soon as it has read one a: no backtracking
        self.assertSafe(r"(a+)+", mode="match")

    def test_search_ends_early_too(self):
        self.assertSafe(r"(a+)+")

    def test_fullmatch_makes_the_same_loop_exponential(self):
        self.assertExponential(r"(a+)+", mode="fullmatch")

    def test_duplicate_alternatives_without_anchor_are_safe_under_match(self):
        self.assertSafe(r"(a|a)*", mode="match")

    def test_unknown_mode_is_rejected(self):
        with self.assertRaises(ValueError):
            analyse("a", mode="findall")


class PossessiveAndAtomicTest(EngineCase):
    def test_possessive_outer_loop_is_safe(self):
        self.assertSafe(r"(a+)++$", mode="match")

    def test_possessive_inner_loop_is_safe(self):
        self.assertSafe(r"^(a++)+$")

    def test_atomic_inner_group_is_safe(self):
        self.assertSafe(r"(?>a+)+$", mode="match")

    def test_possessive_star_of_words_is_safe(self):
        self.assertSafe(r"^(\w+\s?)*+$")

    def test_possessive_loop_is_still_quadratic_under_unanchored_search(self):
        # every start position costs one linear pass that cannot be skipped
        self.assertPolynomial(r"(a+)++$", 2)

    def test_ambiguity_inside_an_atomic_group_still_counts_when_its_body_fails(self):
        self.assertExponential(r"^(?>(a+)+$)")

    def test_atomic_group_that_succeeds_at_once_is_safe(self):
        self.assertSafe(r"^(?>(a+)+)b")

    def test_lazy_quantifiers_are_ambiguous_like_greedy_ones(self):
        self.assertExponential(r"^(a+?)+?$")


class LookaroundTest(EngineCase):
    def test_exponential_body_of_a_lookahead_is_found(self):
        result = self.assertExponential(r"(?=(a+)+$)")
        self.assertIn("inside (?=", result.pumps[0].where)

    def test_negative_lookahead_body_is_analysed_too(self):
        self.assertExponential(r"^(?!(a+)+$)")

    def test_simple_lookahead_is_safe(self):
        self.assertSafe(r"^(?=\d)\w+$")

    def test_lookbehind_is_assumed_to_pass_and_noted(self):
        result = self.assertSafe(r"^a+(?<=a)$")
        self.assertTrue(any("lookbehind" in note for note in result.notes))

    def test_lookahead_does_not_consume_for_the_main_pattern(self):
        self.assertSafe(r"^(?=a+)a$")


class UnsupportedTest(EngineCase):
    def test_backreference_is_reported_unsupported(self):
        result = analyse(r"(a)\1")
        self.assertTrue(any("backreference" in item for item in result.unsupported))
        self.assertFalse(result.safe)

    def test_conditional_is_reported_unsupported(self):
        result = analyse(r"(a)?(?(1)b|c)")
        self.assertTrue(any("conditional" in item for item in result.unsupported))
        self.assertFalse(result.safe)

    def test_pumps_elsewhere_are_still_found_next_to_a_backreference(self):
        result = analyse(r"^(x)\1(a+)+$")
        self.assertTrue(result.unsupported)
        self.assertEqual(result.pumps[0].kind, "exponential")


class InvalidPatternTest(EngineCase):
    def test_unbalanced_parenthesis_is_invalid_with_position(self):
        with self.assertRaisesRegex(InvalidPattern, "position 0"):
            analyse("(")

    def test_reversed_repeat_bounds_are_invalid(self):
        with self.assertRaises(InvalidPattern):
            analyse("a{2,1}")

    def test_reversed_class_range_is_invalid(self):
        with self.assertRaises(InvalidPattern):
            analyse("[z-a]")

    def test_nothing_to_repeat_is_invalid(self):
        with self.assertRaises(InvalidPattern):
            analyse("*a")

    def test_variable_width_lookbehind_is_invalid_because_compile_rejects_it(self):
        with self.assertRaises(InvalidPattern):
            analyse("(?<=a+)b")

    def test_bytes_pattern_is_invalid(self):
        with self.assertRaises(InvalidPattern):
            analyse(b"ab")

    def test_non_integer_flags_are_invalid(self):
        with self.assertRaises(InvalidPattern):
            analyse("a", flags="i")

    def test_locale_flag_with_str_pattern_is_invalid(self):
        with self.assertRaises(InvalidPattern):
            analyse("a", flags=re.LOCALE)

    def test_invalid_pattern_is_a_value_error(self):
        self.assertTrue(issubclass(InvalidPattern, ValueError))


class FlagsTest(EngineCase):
    def test_case_alternatives_are_disjoint_without_ignorecase(self):
        self.assertSafe(r"^(a|AA)*$")

    def test_ignorecase_makes_case_alternatives_overlap(self):
        self.assertExponential(r"^(a|AA)*$", flags=re.IGNORECASE)

    def test_inline_ignorecase_flag_is_honoured(self):
        self.assertExponential(r"(?i)^(a|AA)*$")

    def test_ignorecase_folds_the_kelvin_sign_into_k(self):
        self.assertExponential("(?i)^(k|\u212a\u212a)*$")

    def test_ascii_ignorecase_does_not_fold_the_kelvin_sign(self):
        self.assertSafe("(?ia)^(k|\u212a\u212a)*$")

    def test_dot_excludes_newline_without_dotall(self):
        self.assertSafe(r"^(.|\n)*x$")

    def test_dotall_makes_dot_overlap_newline(self):
        result = self.assertExponential(r"(?s)^(.|\n)*x$")
        self.assertIn("\n", result.pumps[0].pump)

    def test_multiline_caret_is_not_a_search_anchor_but_blocks_the_pump(self):
        self.assertSafe(r"(?m)^a+$")

    def test_multiline_dollar_still_lets_the_loop_backtrack(self):
        self.assertExponential(r"^(a+)+$", flags=re.MULTILINE)

    def test_verbose_flag_ignores_layout(self):
        self.assertExponential("^ ( a+ )+ $", flags=re.VERBOSE)


class AssertionTest(EngineCase):
    def test_word_boundary_at_the_end_lets_search_succeed_at_once(self):
        self.assertSafe(r"\w+\b")

    def test_word_boundary_between_iterations_removes_the_ambiguity(self):
        # \w+\b cannot stop inside a word, so iterations cannot split "aaaa"
        result = self.assertSafe(r"^(\w+\b\s?)*$")
        self.assertTrue(any("\\b" in note for note in result.notes))

    def test_word_boundary_outside_the_loop_keeps_the_pump(self):
        self.assertExponential(r"^\b(\w+\s?)*$")

    def test_strict_end_anchor_behaves_like_dollar(self):
        self.assertExponential(r"^(a+)+\Z")

    def test_dollar_attack_does_not_end_in_a_newline(self):
        # $ also matches before a final newline, so "\n" would let it succeed
        pump = analyse(r"^(a+)+$").pumps[0]
        self.assertNotEqual(pump.suffix, "\n")
        self.assertAttackFails(r"^(a+)+$", pump)


class BoundedRepeatTest(EngineCase):
    def test_huge_upper_bound_is_analysed_as_unbounded_with_a_note(self):
        result = self.assertExponential(r"^(a{1,1000})+$")
        self.assertTrue(any("unbounded" in note for note in result.notes))

    def test_small_bounded_repeat_of_overlapping_alternatives_is_safe(self):
        self.assertSafe(r"^(a|ab){3}$")

    def test_bounded_optional_copies_add_no_false_ambiguity(self):
        self.assertSafe(r"^\d{1,3}(\.\d{1,3}){3}$")

    def test_large_exact_repeat_is_capped_with_a_note(self):
        result = analyse(r"^x{500}$")
        self.assertTrue(any(str(REPEAT_EXPANSION_LIMIT) in note for note in result.notes))

    def test_nested_bounded_repeats_do_not_blow_up(self):
        start = time.process_time()
        analyse(r"^((((a{16}){16}){16}){16})$")
        self.assertLess(time.process_time() - start, SLOWEST_EXPECTED_S)


class BudgetTest(EngineCase):
    def test_ten_thousand_char_literal_finishes_in_time(self):
        start = time.process_time()
        result = analyse("a" * 10_000)
        self.assertLess(time.process_time() - start, SLOWEST_EXPECTED_S)
        self.assertTrue(result.safe)

    def test_ten_thousand_char_chain_of_stars_finishes_or_says_budget(self):
        start = time.process_time()
        result = analyse("(?:x|y)*" * 1250 + "$")
        self.assertLess(time.process_time() - start, WORK_LIMIT_CPU_S)
        self.assertNotIn(TIME_SAFETY_NET, result.unsupported)
        self.assertTrue(result.pumps or BUDGET_EXCEEDED in result.unsupported)

    def test_zero_budget_is_never_called_safe(self):
        result = analyse(r"^(a|b)+$", work_limit=0)
        self.assertIn(BUDGET_EXCEEDED, result.unsupported)
        self.assertFalse(result.safe)

    def test_deeply_nested_groups_do_not_crash(self):
        pattern = "(" * 90 + "a" + ")" * 90
        start = time.process_time()
        result = analyse(pattern)
        self.assertLess(time.process_time() - start, SLOWEST_EXPECTED_S)
        self.assertTrue(result.safe or BUDGET_EXCEEDED in result.unsupported)

    def test_wide_alternation_finishes_in_time(self):
        pattern = "^(" + "|".join(f"w{i}x+" for i in range(800)) + ")+$"
        start = time.process_time()
        result = analyse(pattern)
        self.assertLess(time.process_time() - start, WORK_LIMIT_CPU_S)
        self.assertNotIn(TIME_SAFETY_NET, result.unsupported)


class UnicodeTest(EngineCase):
    def test_non_ascii_literals_appear_in_the_pump(self):
        result = self.assertExponential(r"^(é+)+$")
        self.assertEqual(result.pumps[0].pump, "é")

    def test_unicode_digit_class_overlaps_arabic_indic_digits(self):
        result = self.assertExponential(r"^(\d|[٠-٩][٠-٩])*$")
        self.assertTrue(any("٠" <= ch <= "٩" for ch in result.pumps[0].pump))
        self.assertAttackFails(r"^(\d|[٠-٩][٠-٩])*$", result.pumps[0])

    def test_ascii_flag_keeps_digit_away_from_arabic_indic_digits(self):
        self.assertSafe(r"^(\d|[٠-٩][٠-٩])*$", flags=re.ASCII)

    def test_unicode_word_class_overlaps_accented_letters(self):
        self.assertExponential(r"^(\w|[à-ÿ][à-ÿ])*$")

    def test_astral_plane_characters_are_handled(self):
        self.assertExponential("^(\U0001f600+)+$")


class ResultShapeTest(EngineCase):
    def test_pumps_are_sorted_steepest_first(self):
        result = analyse(r"^(a+)+$|\s+$")
        kinds = [p.kind for p in result.pumps]
        self.assertEqual(kinds, sorted(kinds, key=lambda k: k != "exponential"))

    def test_where_names_the_loop_as_python_parsed_it(self):
        result = analyse(r"^(a+)+$")
        self.assertEqual(result.pumps[0].where, "(a+)+")

    def test_analysis_is_frozen(self):
        result = analyse("a")
        with self.assertRaises(AttributeError):
            result.pumps = ()

    def test_analysis_is_deterministic(self):
        self.assertEqual(analyse(r"^(\w+\s?)*$"), analyse(r"^(\w+\s?)*$"))


class SearchLeadTest(EngineCase):
    """Under re.search the text before the pumps is part of the attack: it can
    make an anchored alternative fail so that every later start is tried."""

    STACK_OVERFLOW_2016 = r"^[\s\u200c]+|[\s\u200c]+$"

    def test_stack_overflow_outage_regex_is_quadratic_under_search(self):
        result = self.assertPolynomial(self.STACK_OVERFLOW_2016, 2)
        self.assertTrue(result.pumps[0].prefix, "needs a lead that defeats the ^ alternative")
        self.assertAttackFails(self.STACK_OVERFLOW_2016, result.pumps[0])

    def test_stack_overflow_outage_regex_is_linear_under_match(self):
        self.assertSafe(self.STACK_OVERFLOW_2016, mode="match")

    def test_stack_overflow_outage_regex_is_linear_under_fullmatch(self):
        self.assertSafe(self.STACK_OVERFLOW_2016, mode="fullmatch")

    def test_anchored_alternative_does_not_hide_an_unanchored_one(self):
        pattern = r"^\d+x|\d+$"
        result = self.assertPolynomial(pattern, 2)
        self.assertAttackFails(pattern, result.pumps[0])

    def test_anchored_whitespace_alternative_needs_a_leading_non_space(self):
        pattern = r"^\s|\s+$"
        result = self.assertPolynomial(pattern, 2)
        self.assertFalse(result.pumps[0].prefix[:1].isspace())
        self.assertAttackFails(pattern, result.pumps[0])

    def test_trailing_whitespace_attack_also_works_after_a_non_space(self):
        pump = analyse(r"\s+$").pumps[0]
        run = _in_child(r"\s+$", 0, "search", "x" + pump.pump * 50 + pump.suffix)
        self.assertIsNone(run.regs)

    def test_late_success_does_not_hide_the_quadratic_scan(self):
        # every ending lets \s\S match at the last space, after n failed starts
        self.assertPolynomial(r"\s+$|\s\S", 2)

    def test_quadratic_lead_attack_really_grows_quadratically(self):
        pump = analyse(self.STACK_OVERFLOW_2016).pumps[0]
        self.assertAttackGrows(self.STACK_OVERFLOW_2016, 0, "search", pump)


class LookaroundEvaluationTest(EngineCase):
    """Pumps are searched for as if lookarounds pass; the re-count then runs
    their bodies on the attack string, so a guard that blocks the pump is seen."""

    STACK_OVERFLOW_REWRITE = r"^[\s\u200c]+|(?<![\s\u200c])[\s\u200c]+$"

    def test_stack_overflow_rewrite_with_lookbehind_guard_is_safe(self):
        self.assertSafe(self.STACK_OVERFLOW_REWRITE)

    def test_stack_overflow_rewrite_really_runs_fast(self):
        run = _in_child(self.STACK_OVERFLOW_REWRITE, 0, "search", "x" + " " * 20_000 + "x")
        self.assertLess(run.cost, SLOWEST_EXPECTED_S)

    def test_negative_lookbehind_guard_makes_trailing_whitespace_safe(self):
        self.assertSafe(r"(?<!\s)\s+$")

    def test_positive_lookbehind_that_lets_every_start_through_stays_quadratic(self):
        result = self.assertPolynomial(r"(?<=\s)\s+$", 2)
        self.assertAttackFails(r"(?<=\s)\s+$", result.pumps[0])

    def test_lookbehind_at_the_start_of_the_string_sees_nothing(self):
        self.assertSafe(r"(?<!a)\s+$", mode="match")
        self.assertPolynomial(r"(?<!a)\s+$", 2)

    def test_lookahead_that_blocks_every_start_is_evaluated_exactly(self):
        self.assertSafe(r"(?=\S)\s+$")

    # What fix.suggest makes of the Cloudflare rule (tests/test_fix.py): every
    # search start guarded, the loops possessive. What is left is real: starts
    # are still tried at each quote that follows a non-quote, and each runs
    # .*=.*+ to the end of the line looking for "=".
    CLOUDFLARE_REWRITE = (r"""(?<!["'\]\}\\\d`\-\+])"""
                          r"""(?:"|'|\]|\}|\\|\d|(?:nan|infinity|true|false|null|undefined|symbol|math)|`|\-|\+)++"""
                          r"""\)*+;?+((?:\s|\-|\~|!|\{\}|\|\||\+)*+.*=.*+)""")

    def test_cloudflare_rewrite_keeps_a_quadratic_that_the_guard_cannot_stop(self):
        result = self.assertPolynomial(self.CLOUDFLARE_REWRITE, 2)
        pump = result.pumps[0]
        self.assertGreater(len(set(pump.pump)), 1, "a run of quotes alone is guarded")
        self.assertAttackGrows(self.CLOUDFLARE_REWRITE, 0, "search", pump)

    def test_cloudflare_rewrite_analysis_finishes_well_inside_the_budget(self):
        # fix.py re-analyses every rewrite; the demo must end on a finished residual
        start = time.process_time()
        result = analyse(self.CLOUDFLARE_REWRITE)
        self.assertLess(time.process_time() - start, SLOWEST_EXPECTED_S)
        self.assertNotIn(BUDGET_EXCEEDED, result.unsupported)
        self.assertEqual((result.pumps[0].kind, result.pumps[0].degree), ("polynomial", 2))

    def test_lookaround_with_atomic_body_is_assumed_to_pass_and_noted(self):
        result = analyse(r"(?<=(?>x))\s+$")
        self.assertEqual(result.pumps[0].degree, 2)
        self.assertTrue(any("assumed to pass everywhere" in note for note in result.notes))


class DeterminismTest(EngineCase):
    """The budget counts work, not seconds: the same input gets the same
    verdict and the same pumps on a fast machine and on a busy one."""

    # https://github.com/DataDog/dd-trace-py/blob/8e480ab54edcd7764fc538b1ad493fd5a9c832bb/ddtrace/settings/_config.py#L50
    # the heaviest regex of the development set; it once ran out of a
    # wall-clock budget on a loaded machine and was proven on another run
    DDTRACE_OBFUSCATION = "(?ix)(?:(?:\"|%22)?)(?:(?:old[-_]?|new[-_]?)?p(?:ass)?w(?:or)?d(?:1|2)?|pass(?:[-_]?phrase)?|secret|(?:api[-_]?|private[-_]?|public[-_]?|access[-_]?|secret[-_]?|app(?:lication)?[-_]?)key(?:[-_]?id)?|token|consumer[-_]?(?:id|key|secret)|sign(?:ed|ature)?|auth(?:entication|orization)?)(?:(?:\\s|%20)*(?:=|%3D)[^&]+|(?:\"|%22)(?:\\s|%20)*(?::|%3A)(?:\\s|%20)*(?:\"|%22)(?:%2[^2]|%[^2]|[^\"%])+(?:\"|%22))|(?: bearer(?:\\s|%20)+[a-z0-9._\\-]+|token(?::|%3A)[a-z0-9]{13}|gh[opsu]_[0-9a-zA-Z]{36}|ey[I-L](?:[\\w=-]|%3D)+\\.ey[I-L](?:[\\w=-]|%3D)+(?:\\.(?:[\\w.+/=-]|%3D|%2F|%2B)+)?|-{5}BEGIN(?:[a-z\\s]|%20)+PRIVATE(?:\\s|%20)KEY-{5}[^\\-]+-{5}END(?:[a-z\\s]|%20)+PRIVATE(?:\\s|%20)KEY(?:-{5})?(?:\\n|%0A)?|(?:ssh-(?:rsa|dss)|ecdsa-[a-z0-9]+-[a-z0-9]+)(?:\\s|%20|%09)+(?:[a-z0-9/.+]|%2F|%5C|%2B){100,}(?:=|%3D)*(?:(?:\\s|%20|%09)+[a-z0-9._-]+)?)"

    def busy_machine(self):
        """One busy-looping process per CPU, stopped when the test ends."""
        hogs = [subprocess.Popen([sys.executable, "-c", "while True: pass"])
                for _ in range(os.cpu_count() or 1)]
        for hog in hogs:
            self.addCleanup(hog.wait)
            self.addCleanup(hog.kill)

    def test_heaviest_dev_regex_gets_the_same_result_on_a_busy_machine(self):
        calm = analyse(self.DDTRACE_OBFUSCATION)
        self.busy_machine()
        self.assertEqual(analyse(self.DDTRACE_OBFUSCATION), calm)
        self.assertNotIn(BUDGET_EXCEEDED, calm.unsupported)
        self.assertTrue(calm.pumps)

    def test_running_out_of_work_stops_at_the_same_point_on_a_busy_machine(self):
        calm = analyse(CLOUDFLARE_2019, work_limit=3_000)
        self.busy_machine()
        busy = analyse(CLOUDFLARE_2019, work_limit=3_000)
        self.assertEqual(busy, calm)
        self.assertIn(BUDGET_EXCEEDED, calm.unsupported)

    def test_time_safety_net_is_reported_apart_from_the_work_limit(self):
        result = analyse(CLOUDFLARE_2019, time_cap_s=0.0)
        self.assertIn(TIME_SAFETY_NET, result.unsupported)
        self.assertNotIn(BUDGET_EXCEEDED, result.unsupported)
        self.assertFalse(result.safe)


class AttackShapeAndWorkLimitTest(EngineCase):
    """Attack strings that must carry what the assertions need, and large or
    nested patterns that must be answered within the work limit."""

    # setuptools/wheel filename regex, CVE-2022-40898:
    # https://github.com/pypa/wheel/blob/c716c87ffa528ac9a31de3ed3217058848dc2cd2/src/wheel/wheelfile.py#L30
    WHEEL_FILENAME = (r"^(?P<namever>(?P<name>.+?)-(?P<ver>.+?))(-(?P<build>\d[^-]*))?" "\n"
                      r"     -(?P<pyver>.+?)-(?P<abi>.+?)-(?P<plat>.+?)\.whl$")

    def assertFlaggedWithinTheWorkLimit(self, pattern, flags=0, mode="search"):
        start = time.process_time()
        result = analyse(pattern, flags, mode)
        self.assertLess(time.process_time() - start, WORK_LIMIT_CPU_S)
        self.assertEqual(result.unsupported, ())   # so neither the work limit nor the net ended it
        self.assertTrue(result.pumps, f"{pattern!r}: no pump; notes: {result.notes}")
        return result

    def test_positive_lookbehind_before_nested_plus_is_exponential(self):
        # the attack must carry the x the lookbehind looks for; without it the
        # pump was never reached and was dropped as "linear"
        result = self.assertExponential(r"(?<=x)(a+)+$")
        self.assertTrue(result.pumps[0].prefix.startswith("x"))
        self.assertAttackGrows(r"(?<=x)(a+)+$", 0, "search", result.pumps[0])

    def test_lookbehind_class_before_word_loop_is_exponential(self):
        result = self.assertExponential(r"(?<=[=:])(\w+\s?)*;")
        self.assertIn(result.pumps[0].prefix[:1], "=:")
        self.assertAttackGrows(r"(?<=[=:])(\w+\s?)*;", 0, "search", result.pumps[0])

    def test_lookbehind_before_overlapping_alternatives_is_exponential(self):
        result = self.assertExponential(r"(?<=x)(a|aa)+$")
        self.assertAttackGrows(r"(?<=x)(a|aa)+$", 0, "search", result.pumps[0])

    def test_counting_repeat_gets_an_attack_that_really_fails(self):
        # a pump of "a"s satisfies (.*a){6} after six of them; the attack must avoid "a"
        result = self.assertFlaggedWithinTheWorkLimit(r"(.*a){6}")
        self.assertNotIn("a", result.pumps[0].pump)
        self.assertAttackFails(r"(.*a){6}", result.pumps[0], repeats=12)
        self.assertAttackGrows(r"(.*a){6}", 0, "search", result.pumps[0])

    def test_lazy_counting_repeat_is_flagged_within_the_work_limit(self):
        result = self.assertFlaggedWithinTheWorkLimit(r"(.*?,){11}P")
        # twelve pumps hold eleven commas: enough for every group, still fast
        self.assertAttackFails(r"(.*?,){11}P", result.pumps[0], repeats=12)

    def test_twelve_dot_star_groups_are_flagged_within_the_work_limit(self):
        result = self.assertFlaggedWithinTheWorkLimit(r"(.*a){12}")
        self.assertAttackGrows(r"(.*a){12}", 0, "search", result.pumps[0])

    def test_three_hundred_stars_are_polynomial_within_the_work_limit(self):
        result = self.assertFlaggedWithinTheWorkLimit("a*" * 300 + "b")
        self.assertEqual(result.pumps[0].kind, "polynomial")
        self.assertGreater(result.pumps[0].degree, 2)

    def test_long_literal_is_safe_at_once_in_every_mode(self):
        for mode in ("search", "match", "fullmatch"):
            with self.subTest(mode=mode):
                start = time.process_time()
                result = self.assertSafe("a" * 99_999, mode=mode)
                self.assertLess(time.process_time() - start, SLOWEST_EXPECTED_S)
                self.assertTrue(any("one way only" in note for note in result.notes))

    def test_alternation_without_repeat_still_gets_the_full_analysis(self):
        # (a|a) twice has no loop but two parses per pair: not the literal fast path
        result = analyse("(?:a|ab)(?:a|ab)c")
        self.assertFalse(any("one way only" in note for note in result.notes))

    def test_two_hundred_nested_groups_are_safe_at_once(self):
        start = time.process_time()
        self.assertSafe("(" * 200 + "a" + ")" * 200)
        self.assertLess(time.process_time() - start, SLOWEST_EXPECTED_S)

    def test_wheel_filename_regex_is_analysed_within_the_work_limit(self):
        result = self.assertFlaggedWithinTheWorkLimit(self.WHEEL_FILENAME, re.VERBOSE, "match")
        self.assertAttackGrows(self.WHEEL_FILENAME, re.VERBOSE, "match", result.pumps[0])


class InternalsTest(EngineCase):
    """Small facts the analysis rests on, tested directly so that a slip in
    one of them cannot hide behind the end-to-end verdicts."""

    def test_negated_class_matches_what_the_class_does_not(self):
        charset = parse("[^ab]").root.charset
        self.assertTrue(charset.matches("c"))
        self.assertFalse(charset.matches("a"))

    def automaton(self, pattern):
        return build(parse(pattern), search=False, budget=Budget(10**6, 10.0))

    def test_lookahead_body_is_simulated_past_its_first_character(self):
        nfa = self.automaton("(?=ab)")
        empty_match = nfa.final[START]
        self.assertEqual(nfa.parses(empty_match, "ab", 0), 1)
        self.assertEqual(nfa.parses(empty_match, "ac", 0), 0)

    def test_lookaround_bodies_are_outside_the_main_search(self):
        nfa = self.automaton("a(?=b)")
        main = {x for x, pos in enumerate(nfa.positions) if pos.text == "a"}
        island = {x for x, pos in enumerate(nfa.positions) if pos.text == "b"}
        self.assertTrue(main <= nfa.universe(TOP_SCOPE))
        self.assertFalse(island & nfa.universe(TOP_SCOPE))

    def test_assertions_at_the_end_of_a_text_look_at_its_last_character(self):
        nfa = build(parse(r"\b"), search=True, budget=Budget(10**6, 10.0))
        budget = Budget(10**6, 10.0)
        view = View(nfa, TOP_SCOPE, set(), nfa.final, budget)
        attacks = AttackBuilder(nfa, "search", budget, view, Notes())
        self.assertEqual(attacks._look_back("a!"), attacks._look_back("!"))
        self.assertNotEqual(attacks._look_back("!a"), attacks._look_back("!"))

    def attack_builder(self, pattern, mode="match"):
        budget = Budget(10**6, 10.0)
        nfa = build(parse(pattern), search=mode == "search", budget=budget)
        view = View(nfa, TOP_SCOPE, set(), nfa.final, budget)
        return AttackBuilder(nfa, mode, budget, view, Notes()), view

    def test_range_ends_and_their_neighbours_are_sampled(self):
        points = parse("[k-m]").root.charset.sample_points()
        self.assertTrue({ord(c) for c in "jkmn"} <= points)

    def test_a_single_character_is_compiled_as_a_literal(self):
        # the matcher compiles a lone character as a literal, not as a class
        self.assertEqual(_compiled(parse("x").root.charset).pattern, "x")

    def test_a_conditional_is_written_back_with_and_without_its_no_branch(self):
        self.assertEqual(render(parse(r"(a)?(?(1)b|c)").root), r"(a)?(?(1)b|c)")
        self.assertEqual(render(parse(r"(a)?(?(1)b)").root), r"(a)?(?(1)b)")

    def test_an_unprintable_character_is_written_as_its_escape(self):
        self.assertEqual(render(parse("\x00").root), r"\x00")

    def test_runs_that_all_die_leave_no_position_alive_but_do_not_succeed(self):
        attacks, view = self.attack_builder("ab")
        self.assertEqual(attacks._run(view, {START}, "xx", 0, 2, True), set())

    def test_an_atomic_group_ends_only_where_it_cannot_go_on(self):
        # (?>a+) on "aa!": counted as holding on, the group can end only once,
        # before "!", not also after the first "a"
        attacks, view = self.attack_builder("(?>a+)")
        self.assertEqual(attacks._work(view, START, "", "aa!", commit=True).succeeded, 1)

    def test_the_plain_ending_is_the_most_foreign_character(self):
        attacks, _ = self.attack_builder("ab")
        self.assertEqual(attacks._plain_ending(), "!")

    def test_lookaheads_within_a_scope_skip_those_inside_lookbehinds(self):
        nfa = self.automaton(r"(?=x)(?>a(?=b))(?<=(?=c)c)")

        def texts(scope):
            return sorted(nfa.scopes[s].text for s in nfa.lookaheads_within(scope))

        atomic = next(s for s, scope in enumerate(nfa.scopes) if scope.kind == "atomic")
        inner = next(s for s, scope in enumerate(nfa.scopes) if scope.text == "(?=b)")
        self.assertEqual(texts(TOP_SCOPE), ["(?=b)", "(?=x)"])
        self.assertEqual(texts(atomic), ["(?=b)"])
        self.assertEqual(texts(inner), [])


class GraphsTest(unittest.TestCase):
    """graphs.components on small graphs, nested cycles included."""

    def components_of(self, graph):
        found = components(list(graph), lambda node: graph[node], Budget(10**6, 10.0))
        return [sorted(component) for component in found]

    def test_a_cycle_back_to_the_first_node_is_one_component(self):
        self.assertEqual(self.components_of({1: [2], 2: [1]}), [[1, 2]])

    def test_nested_cycles_and_a_tail_are_found_sinks_first(self):
        graph = {1: [2], 2: [3, 1], 3: [4], 4: [3, 5], 5: []}
        self.assertEqual(self.components_of(graph), [[5], [3, 4], [1, 2]])

    def test_a_cycle_inside_a_cycle_is_one_component(self):
        graph = {1: [2], 2: [3], 3: [2, 1], 4: [1]}
        self.assertEqual(self.components_of(graph), [[1, 2, 3], [4]])


class WorkUnitsTest(unittest.TestCase):
    """The work units four tiny analyses spend, pinned: what each step
    charges is what makes the verdict the same on every machine, so a change
    in it must be deliberate (and the limit recalibrated)."""

    EXPECTED = {(r"^(a+)+$", "fullmatch"): 490, (r"\s+$", "search"): 4473,
                (r"(?=b+\W)", "search"): 3467, (r"(?:ab|ac|bc)d", "search"): 714}

    def test_tiny_analyses_spend_exactly_the_pinned_work(self):
        for (pattern, mode), expected in self.EXPECTED.items():
            with self.subTest(pattern=pattern, mode=mode):
                budget = Budget(10**9, 60.0)
                automaton = build(parse(pattern), mode == "search", budget)
                _PumpFinder(automaton, mode, budget).run()
                self.assertEqual(budget.used, expected)


class BranchPriorityAndReachTest(EngineCase):
    """Rules about which alternatives and loops can hide a pump: branch
    order, unreachable loops, atomic groups and lookaheads that read a run.
    Each case was first found by the differential fuzzer (bench/fuzz.py)."""

    def test_an_alternative_that_matches_the_readable_letter_does_not_hide_the_pump(self):
        # [ab] matches "a" at once, but "c" * n makes [a-c]*?b retry at every start
        for pattern in ("[ab]|[a-c]*?b", "b|[bc]*b", "[ab]|[a-c]*b"):
            with self.subTest(pattern=pattern):
                result = self.assertPolynomial(pattern, 2)
                self.assertAttackGrows(pattern, 0, "search", result.pumps[0])

    def test_a_later_branch_that_matches_does_not_stop_an_earlier_ones_backtracking(self):
        # sre tries a+a+b fully before the empty branch the parser left after "a"
        for pattern in ("a(?:a+){2}b|a", "aa+a+b|a"):
            with self.subTest(pattern=pattern):
                result = self.assertPolynomial(pattern, 2, mode="match")
                self.assertAttackGrows(pattern, 0, "match", result.pumps[0])

    def test_a_loop_behind_an_unreachable_one_still_starts_a_chain(self):
        # a* comes after a \b that no word character before it passes. The
        # three copies of \w{2,} make it cubic: re.fullmatch on "0" + "aa" * n
        # + "!" took 0.34, 2.9 and 23.9 s at n = 250, 500, 1,000 (x8.3)
        result = self.assertPolynomial(r"\d(?:(\ba*|\w{2,}){1,3}c{1,3})", 3, mode="fullmatch")
        self.assertTrue(result.pumps[0].where.startswith("\\w{2,}"), result.pumps[0])

    def test_a_cubic_body_inside_an_optional_atomic_prefix_is_found(self):
        pattern = (r"(?>((?>c{2,}a|\B^).|a[ab](?!a|c{2}a(?<!b))|([bc]c{2,}[a-c]|c+(?<=a)b+?)?+)?"
                   r"\d(?:(\ba*|\w{2,}){1,3}c{1,3}))\b")
        self.assertFalse(analyse(pattern, 0, "fullmatch").safe)

    def test_a_lookahead_that_reads_the_run_costs_a_degree_under_search(self):
        # (?=[ab]*) reads the rest of the run at every start before \A fails
        result = analyse(r"(?>(?=[ab]*)\Aa)?+\b")
        self.assertTrue(result.pumps)
        self.assertEqual(result.pumps[0].degree, 2)

    def test_an_atomic_loop_that_reads_the_run_costs_a_degree_under_search(self):
        result = analyse(r"(?<![ab])[ab]*(?>\s{2,})\B|(?<=a)")
        self.assertTrue(result.pumps)
        self.assertAttackGrows(r"(?<![ab])[ab]*(?>\s{2,})\B|(?<=a)", 0, "search", result.pumps[0])


class CaseFoldingConditionalAndBudgetTest(EngineCase):
    """sre's own case folding, pumps through conditionals, and analyses that
    must end with their pumps rather than out of budget."""

    def test_dotted_capital_i_folds_to_i_as_in_sre(self):
        # str.lower() makes U+0130 two characters; sre lowers it to "i"
        self.assertExponential("(?i)(?:ia|\u0130a)+$", mode="fullmatch")

    def test_exponential_pump_is_ranked_before_polynomial_ones_under_search(self):
        self.assertExponential("(?i)(?:ia|\u0130a)+$")

    def test_case_variants_agree_with_sre_wherever_folding_is_special(self):
        # every code point whose full and simple lowercase differ, or whose
        # casefold differs from its simple lowercase, or with extra folds
        special = [cp for cp in range(0x110000)
                   if (chr(cp).lower() != chr(_sre.unicode_tolower(cp))
                       or chr(cp).casefold() != chr(_sre.unicode_tolower(cp))
                       or _sre.unicode_tolower(cp) in _casefix._EXTRA_CASES)]
        self.assertGreater(len(special), 100)
        for cp in special:
            ch = chr(cp)
            literal = re.compile("(?i)" + re.escape(ch))
            variants = case_variants(ch, ascii_only=False)
            candidates = variants | set(ch.lower()) | set(ch.upper()) | set(ch.casefold())
            with self.subTest(code_point=hex(cp)):
                accepted = {d for d in candidates if literal.fullmatch(d)}
                self.assertEqual(accepted, variants & candidates)
                charset = parse("(?i)" + re.escape(ch)).root.charset
                self.assertEqual({d for d in candidates if charset.matches(d)}, accepted)

    def test_a_pump_through_a_conditional_is_not_reported(self):
        result = analyse(r"(a)?(?(1)b|c)+$")
        self.assertEqual(result.pumps, ())
        self.assertTrue(any("conditional" in item for item in result.unsupported))

    def test_a_pump_outside_a_conditional_is_still_reported(self):
        result = analyse(r"^(?:(a+)+$|(x)?(?(2)y))")
        self.assertEqual(result.pumps[0].kind, "exponential")
        self.assertTrue(any("conditional" in item for item in result.unsupported))

    def test_backreference_is_listed_as_unsupported_next_to_its_pump(self):
        result = analyse(r"(a+)\1+$")
        self.assertTrue(any("backreference" in item for item in result.unsupported))

    def test_deeply_nested_bounded_repeats_are_exponential_not_out_of_budget(self):
        result = self.assertExponential(r"((a{1,10}){1,10}){1,10}$")
        self.assertTrue(any("analysed as unbounded" in note for note in result.notes))

    def test_many_overlapping_alternatives_are_exponential_within_the_work_limit(self):
        result = self.assertExponential("(" + "|".join("a" * i for i in range(1, 60)) + ")+$")
        self.assertNotIn(BUDGET_EXCEEDED, result.unsupported)

    def test_forty_unanchored_stars_end_at_once_and_are_safe(self):
        self.assertSafe("(?:a|b)*" * 40)

    def test_running_out_of_work_says_whether_pumps_were_kept(self):
        result = analyse(r"^(a|b)+$", work_limit=0)
        self.assertTrue(any("no pump was found" in note for note in result.notes))


class LookaheadAndCycleChoiceTest(EngineCase):
    """Lookaheads decided only by text that exists, and the choice between
    several cycles of one component (cases from bench/fuzz.py)."""

    def test_a_lookahead_loop_rereads_the_run_at_every_start(self):
        result = self.assertPolynomial(r"(?=b+\W)", 2)
        self.assertAttackGrows(r"(?=b+\W)", 0, "search", result.pumps[0])

    def test_a_lookahead_is_not_decided_by_text_that_is_not_there_yet(self):
        # a sentinel after the known text once satisfied \W and made the
        # search look as if it always succeeded at the first start
        self.assertPolynomial(r"(?=b+b\W|a(?<=a))", 2, flags=re.DOTALL)

    def test_an_unreachable_cycle_does_not_hide_a_reachable_one(self):
        # the cycle through the dot needs an "a" before it; the b{0,2} one does not
        for pattern in (r"(b{0,2}|(?<=a).)*", r"([^a]{0,2}|(?<!b)(?<=a).)*?"):
            with self.subTest(pattern=pattern):
                result = self.assertExponential(pattern, mode="fullmatch")
                self.assertAttackGrows(pattern, 0, "fullmatch", result.pumps[0])

    def test_a_cycle_whose_word_the_assertions_block_does_not_hide_another(self):
        self.assertExponential(r"(?:c{0,2}+((\B|c)(\sa)*+)+b){2,}?\d", mode="fullmatch")

    def test_a_lookahead_inside_an_atomic_loop_rescans_at_every_round(self):
        pattern = r"a(?>a(?=a[a-c]+b))+"
        result = self.assertPolynomial(pattern, 2, mode="match")
        self.assertAttackGrows(pattern, 0, "match", result.pumps[0])


class FiniteBlowupTest(EngineCase):
    """Patterns with no pump whose own size gives one input too many parses
    (Russ Cox's a?^n a^n): reported as FINITE with a fixed attack, never safe."""

    def assertFinite(self, pattern, mode="fullmatch"):
        result = analyse(pattern, 0, mode)
        self.assertTrue(result.pumps, f"{pattern!r} called safe; notes: {result.notes}")
        pump = result.pumps[0]
        self.assertEqual((pump.kind, pump.pump), (FINITE, ""))
        self.assertLessEqual(len(pump.attack(0)), 201)
        return pump

    def test_optional_then_required_letters_blow_up_with_the_pattern(self):
        for n in (20, 25):
            with self.subTest(n=n):
                self.assertFinite("a?" * n + "a" * n)

    def test_the_fixed_attack_is_no_shorter_than_the_pattern_needs(self):
        # sre refuses an input shorter than 25 characters before trying anything
        pump = self.assertFinite("a?" * 25 + "a" * 25)
        self.assertGreaterEqual(len(pump.prefix), 25)

    def test_russ_cox_pattern_is_proven_to_hang_in_cpython(self):
        result = check("a?" * 25 + "a" * 25, 0, "fullmatch", prove=True, fix=False,
                       budget_s=0.25)
        self.assertIs(result.verdict, Verdict.HANGS_PROVEN, result.notes)

    def test_the_fixed_attack_makes_the_match_fail(self):
        pattern = "a?" * 20 + "a" * 20
        self.assertAttackFails(pattern, self.assertFinite(pattern), mode="fullmatch", repeats=0)

    def test_the_blowup_is_found_under_search_too(self):
        self.assertFalse(analyse("a?" * 25 + "a" * 25).safe)

    def test_written_out_duplicate_alternatives_blow_up(self):
        self.assertFinite("(?:a|a)" * 24)

    def test_nested_bounded_repeats_blow_up(self):
        self.assertFinite("(a{1,10}){1,10}")

    def test_a_bounded_repeat_past_the_unroll_limit_is_a_loop(self):
        self.assertExponential("(a|a){20}", mode="fullmatch")

    def test_few_parses_stay_safe(self):
        self.assertSafe("(?:a|a)" * 8, mode="fullmatch")


class NestingTest(EngineCase):
    """Patterns nested deeper than the analysis takes are unsupported, at once."""

    def test_three_hundred_nested_groups_are_unsupported_not_a_crash(self):
        start = time.process_time()
        result = analyse("(" * 300 + "a" + ")" * 300 + "*b")
        self.assertLess(time.process_time() - start, SLOWEST_EXPECTED_S)
        self.assertTrue(any("nested" in item and "deep" in item for item in result.unsupported),
                        result.unsupported)

    def test_a_thousand_nested_groups_are_refused_or_unsupported(self):
        # CPython's own parser may already refuse this depth
        try:
            result = analyse("(" * 1000 + "a" + ")" * 1000 + "*b")
        except InvalidPattern:
            return
        self.assertFalse(result.safe)


class BenchRegressionTest(EngineCase):
    """Regexes the development benchmark (data/regexes.json) caught hangproof
    calling clear, or flagging with an attack too weak to hang, while another
    tool's attack hung CPython's re. Each test asserts a pump and that its
    attack really slows re down faster than the input grows."""

    def assertHangs(self, pattern, flags, mode):
        result = analyse(pattern, flags, mode)
        self.assertTrue(result.pumps, f"{pattern!r} called clear; notes: {result.notes}")
        self.assertAttackGrows(pattern, flags, mode, result.pumps[0])
        return result

    def test_cpython_doctest_exception_re_is_flagged_with_an_attack_that_hangs(self):
        # https://github.com/python/cpython/blob/v3.12.8/Lib/doctest.py#L619
        # the pump must be spelled with newlines, which the multiline $ and ^ let through
        self.assertHangs("\n        # Grab the traceback header.  Different versions of Python have\n        # said different things on the first traceback line.\n        ^(?P<hdr> Traceback\\ \\(\n            (?: most\\ recent\\ call\\ last\n            |   innermost\\ last\n            ) \\) :\n        )\n        \\s* $                # toss trailing whitespace on the header.\n        (?P<stack> .*?)      # don't blink: absorb stuff until...\n        ^ (?P<msg> \\w+ .*)   #     a line *starts* with alphanum.\n        ", re.X | re.M | re.S, "match")

    def test_django_plural_forms_re_is_flagged_with_an_attack_that_hangs(self):
        # https://github.com/django/django/blob/5.1.4/django/core/management/commands/makemessages.py#L28
        # the pump must end in a newline so that the multiline ^ lets the next start through
        self.assertHangs("^(?P<value>\"Plural-Forms.+?\\\\n\")\\s*$", re.M | re.S, "search")

    def test_ip_address_zone_string_cve_2026_111997_is_flagged_with_an_attack_that_hangs(self):
        # https://github.com/beaugunderson/ip-address/commit/ec80fcd5d7b97defecfd39717d782a9f9f8b89dd
        # the ending must be two characters: a lone newline lets $ match
        self.assertHangs("%.*$", 0, "search")

    def test_markdown_footnote_block_re_is_flagged_with_an_attack_that_hangs(self):
        # https://github.com/Python-Markdown/markdown/blob/3.7/markdown/extensions/footnotes.py#L219
        # the longest chain on paper is blocked by $; the next one, spelled with a newline, is not
        self.assertHangs("^[ ]{0,3}\\[\\^([^\\]]*)\\]:[ ]*(.*)$", re.M, "search")

    def test_octokit_request_error_is_flagged_with_an_attack_that_hangs(self):
        # https://github.com/octokit/request-error.js/commit/d558320874a4bc8d356babf1079e6f0056a59b9e
        # the ending must be two characters: a lone newline lets $ match
        self.assertHangs(" .*$", 0, "search")

    def test_pacote_add_git_sha_cve_2026_9496_is_flagged_with_an_attack_that_hangs(self):
        # https://github.com/npm/pacote/commit/627a7dc1a214d857472a13b48e42559c75288c9e
        # the ending must be two characters: a lone newline lets $ match
        self.assertHangs("#.*$", 0, "search")

    def test_requests_get_encodings_xml_re_is_flagged_with_an_attack_that_hangs(self):
        # https://github.com/psf/requests/blob/v2.32.3/src/requests/utils.py#L505
        # the first chain tried is linear; the .*? then .+? chain is not
        self.assertHangs("^<\\?xml.*?encoding=[\"\\']*(.+?)[\"\\'>]", 0, "search")

    def test_sshpk_sshkey_re_cve_2018_3737_is_flagged_with_an_attack_that_hangs(self):
        # https://github.com/joyent/node-sshpk/commit/46065d38a5e6d1bccf86d3efb2fb83c14e3f9957
        # the ending must be two characters: a lone newline lets $ match
        self.assertHangs("^([a-z0-9-]+)[ \\t]+([a-zA-Z0-9+\\/]+[=]*)([\\n \\t]+([^\\n]+))?$", 0, "search")

    def test_uap_core_smartwatch_cve_2020_5243_fixed_is_flagged_with_an_attack_that_hangs(self):
        # https://github.com/ua-parser/uap-core/commit/0afd61ed85396a3b5316f18bfd1edfaadf8e88e1
        # the pump must end in a non-word character so that \b lets the next start through
        self.assertHangs("\\bSmartWatch {0,2}\\( {0,2}([^;]+) {0,2}; {0,2}([^;]+) {0,2};", 0, "search")

    def test_django_truncator_words_cve_2024_27351_is_flagged_with_an_attack_that_hangs(self):
        # https://github.com/django/django/commit/072963e4c4d0b3a7a8c5412bc0c7d27d1a9c3521
        # spelled with letters the second alternative succeeds at once; spelled with < it does not
        self.assertHangs("<[^>]+?>|([^<>\\s]+)", re.S, "search")

    def test_path_parse_posix_cve_2021_23343_is_flagged_with_an_attack_that_hangs(self):
        # https://github.com/jbgutierrez/path-parse/commit/eca63a7b9a473bf6978a2f5b7b3343662d1506f7
        # every ending matches; the attack must make the success rare, not absent
        self.assertHangs("^(\\/?|)([\\s\\S]*?)((?:\\.{1,2}|[^\\/]+?|)(\\.[^.\\/]*|))(?:[\\/]*)$", 0, "search")

    def test_path_parse_win32_cve_2021_23343_is_flagged_with_an_attack_that_hangs(self):
        # https://github.com/jbgutierrez/path-parse/commit/eca63a7b9a473bf6978a2f5b7b3343662d1506f7
        # every ending matches; the attack must make the success rare, not absent
        self.assertHangs("^([\\s\\S]*?)((?:\\.{1,2}|[^\\\\\\/]+?|)(\\.[^.\\/\\\\]*|))(?:[\\\\\\/]*)$", 0, "search")

    def test_shescape_unix_curly_braces_cve_2022_25918_is_flagged_with_an_attack_that_hangs(self):
        # https://github.com/ericcornelissen/shescape/commit/552e8eab56861720b1d4e5474fb65741643358f9
        # the work is in the lookahead body, which runs at every start
        self.assertHangs("(?<!\\{)\\{+(?=(?:[^{][^,.]*)?[,.][^}]*\\})", 0, "search")

    def test_ssri_cve_2021_27290_is_flagged_with_an_attack_that_hangs(self):
        # https://github.com/npm/ssri/commit/76e223317d971f19e4db8191865bdad5edee40d2
        # the prefix must hold the 44 required characters of {44,88}
        self.assertHangs("^([a-z0-9]+)-([A-Za-z0-9+/=]{44,88})(\\?[\\x21-\\x7E]*)*$", 0, "search")


class BuildingBlockTest(EngineCase):
    """Fast checks of the facts the verdicts rest on, one per rule, so that a
    slip in one cannot hide behind an end-to-end verdict that happens to
    come out right anyway (each was a surviving mutant in a mutation run)."""

    def automaton(self, pattern):
        return build(parse(pattern), search=False, budget=Budget(10**6, 10.0))

    def test_ascii_digits_run_from_0_to_9(self):
        self.assertTrue(all(syntax.in_category("digit", ch, True) for ch in "0123456789"))
        self.assertFalse(any(syntax.in_category("digit", ch, True) for ch in "/:\u0660"))

    def test_dollar_holds_at_the_end_and_before_a_final_newline_only(self):
        self.assertTrue(syntax.gate_holds(syntax.END, "ab", 2, False))
        self.assertTrue(syntax.gate_holds(syntax.END, "a\n", 1, False))
        self.assertFalse(syntax.gate_holds(syntax.END, "a\nb", 1, False))
        self.assertFalse(syntax.gate_holds(syntax.STRICT_END, "a\n", 1, False))

    def test_lookaheads_and_lookbehinds_keep_their_direction_and_width(self):
        ahead = parse("(?=ab)").root
        behind = parse("(?<=ab)c").root.parts[0]
        self.assertEqual((ahead.ahead, ahead.width), (True, 0))
        self.assertEqual((behind.ahead, behind.width), (False, 2))

    def test_the_automaton_remembers_how_far_back_lookbehinds_read(self):
        self.assertEqual(self.automaton("(?<=abc)d").history, 3)
        self.assertEqual(self.automaton("(?=abc)d").history, 0)

    def test_repeats_past_the_expansion_limits_make_simulation_inexact(self):
        self.assertTrue(self.automaton("a{2,5}").exact)
        self.assertFalse(self.automaton("a{0,%d}" % (REPEAT_EXPANSION_LIMIT + 1)).exact)
        self.assertFalse(self.automaton("a{200}").exact)
        self.assertFalse(self.automaton("(?:%s){0,16}" % ("x" * 20)).exact)   # 320 positions

    def test_a_lookahead_that_needs_unread_text_is_undecided(self):
        nfa = self.automaton("(?=ab)")
        scope = next(s for s, inner in enumerate(nfa.scopes) if inner.kind == LOOKAHEAD)
        gate = LookGate(scope, True, False, 0)
        # only "a" is real text: (?=ab) might still pass, but surely is not known to
        self.assertTrue(nfa.holds(gate, "a\x00", 0, known=1, undecided=True))
        self.assertFalse(nfa.holds(gate, "a\x00", 0, known=1, undecided=False))
        self.assertFalse(nfa.holds(gate, "a", 0))
        self.assertTrue(nfa.holds(gate, "ab", 0))
        # at the end of the real text, nothing of the body is read yet
        self.assertTrue(nfa.holds(gate, "a\x00", 1, known=1, undecided=True))
        self.assertFalse(nfa.holds(gate, "a\x00", 1, known=1, undecided=False))
        self.assertFalse(nfa.holds(gate, "a", 1))
        # where the text really ends, nothing is undecided
        self.assertFalse(nfa.holds(gate, "a", 0, undecided=True))
        self.assertFalse(nfa.holds(gate, "a", 1, undecided=True))

    def test_folding_many_assertion_sets_keeps_the_free_parses(self):
        ways = {frozenset(): 1, **{frozenset({f"gate {i}"}): 1 for i in range(MAX_GATE_SETS)}}
        folded = Paths.of(ways)
        self.assertTrue(folded.free)
        self.assertIn(syntax.UNKNOWN, folded.gates)

    def test_assertions_that_cannot_pass_where_a_path_sits_are_dropped(self):
        paths = FREE.plus(gated(syntax.START))
        self.assertEqual(possible(paths, from_start=False, char_follows=False), FREE)
        self.assertIs(possible(paths, from_start=True, char_follows=False), paths)
        self.assertIsNone(possible(gated(syntax.STRICT_END), from_start=True, char_follows=True))

    def test_running_out_of_work_is_reported(self):
        budget = Budget(10, 60.0)
        budget.spend(10)
        self.assertFalse(budget.exhausted())
        with self.assertRaises(BudgetExceeded):
            budget.spend(1)
        self.assertTrue(budget.exhausted())

    def test_a_construct_the_converter_does_not_know_is_reported_unsupported(self):
        converter = syntax._Converter()
        node = converter.item(sre.FAILURE, None, 0)
        self.assertEqual(node.gate, syntax.UNKNOWN)
        self.assertTrue(any("is not analysed" in text for text in converter.unsupported.as_tuple()))

    def test_a_pattern_with_an_unknown_construct_is_not_called_safe(self):
        real_parse = _parser.parse

        def with_unknown_item(pattern, flags=0):
            tree = real_parse(pattern, flags)
            tree.getwidth()   # cached before the item it cannot measure is added
            tree.append((sre.FAILURE, None))
            return tree

        with mock.patch.object(syntax._parser, "parse", with_unknown_item):
            result = analyse("a+b")
        self.assertTrue(any("is not analysed" in text for text in result.unsupported))
        self.assertFalse(result.safe)

    def test_an_unfinished_pair_search_with_nothing_found_is_not_called_safe(self):
        with mock.patch.object(ambiguity, "MAX_PRODUCT_STATES", 3):
            result = analyse(r"^(?:ab|cd)*$", mode="fullmatch")
        self.assertIn(BUDGET_EXCEEDED, result.unsupported)
        self.assertFalse(result.safe)

    def test_a_pump_no_attack_string_reaches_is_kept_as_a_static_finding(self):
        # (?=.b) reads past the prefix "a": assumed to pass while spelling it,
        # it fails on every attack, so the growth check never reaches the pump
        result = self.assertExponential(r"(?=.b)(a|a)+$", mode="fullmatch")
        self.assertTrue(any("as a static finding" in note for note in result.notes))

    def test_a_pump_behind_a_position_where_the_match_may_end_is_found(self):
        # the empty branch makes "a" a place to end; the pair search must pass it
        self.assertExponential(r"a(?:(a+)+b|)", mode="match")

    def test_pairs_off_the_diagonal_on_places_to_end_are_not_explored(self):
        # explored, the pair product of 40 stars takes about 3.4 million units
        result = analyse(r"(?:a|b)*" * 40, work_limit=DEFAULT_WORK_LIMIT // 4)
        self.assertEqual((result.pumps, result.unsupported), ((), ()))

    def test_cycles_that_part_and_meet_again_are_exponential(self):
        # no edge with two parses: the two runs part on one position and meet later
        for pattern in (r"^([a-c]+[b-d]+)+$", r"^(?:a\w*|\d)+$", r"^(x+x+)+y"):
            with self.subTest(pattern=pattern):
                self.assertExponential(pattern)

    def test_a_scan_that_always_stops_at_the_first_start_leaves_the_chain(self):
        # a*a*b fails slowly, then the branch "a" matches at the same start
        result = self.assertPolynomial("a*a*b|a", 2)
        self.assertEqual(result.pumps[0].where, "a* then a*")

    def test_counting_stops_as_soon_as_the_runs_reach_the_limit(self):
        # (a|a) three times: 1, then 2, then 4 runs, so 3 in all after two characters
        budget = Budget(10**6, 10.0)
        nfa = build(parse("(?:a|a){3}"), search=False, budget=budget)
        view = View(nfa, TOP_SCOPE, set(), nfa.final, budget)
        attacks = AttackBuilder(nfa, "match", budget, view, Notes())
        work = attacks._work(view, START, "", "aaa", stop_at=3)
        self.assertEqual((work.total, work.read), (3, 2))


class WordBoundaryChainTest(EngineCase):
    r"""\b or (?<!\w) in front of separator-delimited words under re.search
    The letter \w links the search scan to \w+, but on
    "a" * n the boundary passes at one start only, so that pump is linear;
    the quadratic one runs across words, "a " * n, since re.search retries at
    every word start, where \b passes."""

    PATTERNS = (r"\b(\w+\s+)*\w+\.", r"\b(?:\w+\s+)*\w+:", r"\b(\w+,)*\w+;",
                r"\b(\w+-)*\w+@", r"(?<!\w)(\w+\s+)*\w+\.")

    def test_the_pump_spans_a_separator_and_is_quadratic(self):
        for pattern in self.PATTERNS:
            with self.subTest(pattern=pattern):
                pump = self.assertPolynomial(pattern, 2).pumps[0]
                self.assertTrue(any(not ch.isalnum() and ch != "_" for ch in pump.pump), pump)
                self.assertAttackFails(pattern, pump)

    def test_the_pumps_are_proven_to_hang_in_cpython(self):
        for pattern in self.PATTERNS:
            with self.subTest(pattern=pattern):
                result = check(pattern, 0, "search", prove=True, fix=False)
                self.assertIs(result.verdict, Verdict.HANGS_PROVEN, result.notes)


class PerStartBlowupTest(EngineCase):
    r"""Bounded repeats of bounded repeats under re.search.
    (a{1,5}){1,5}b has no loop, but each start splits the next 25 a's in
    3,905 ways, and re.search tries every start. Measured in CPython on
    "a" * n + "!": 0.87 s at 12,500, 1.77 s at 25,000, 3.55 s at 50,000,
    7.13 s at 100,000, so the time doubles with n: linear, thousands of
    times over. It is reported as a FINITE finding (no degree claimed) with
    an attack sized to about a second."""

    PATTERNS = (r"(a{1,5}){1,5}b", r"(\w{1,6}){1,6}@")

    def test_nested_bounded_repeats_are_a_finite_finding_under_search(self):
        for pattern in self.PATTERNS:
            with self.subTest(pattern=pattern):
                result = analyse(pattern)
                self.assertTrue(result.pumps, f"{pattern!r} called safe; notes: {result.notes}")
                pump = result.pumps[0]
                self.assertEqual((pump.kind, pump.pump, pump.degree), (FINITE, "", None))
                self.assertGreater(len(pump.prefix), 1000)

    def test_nested_bounded_repeats_are_proven_to_hang_in_cpython(self):
        for pattern in self.PATTERNS:
            with self.subTest(pattern=pattern):
                result = check(pattern, 0, "search", prove=True, fix=False, budget_s=0.25)
                self.assertIs(result.verdict, Verdict.HANGS_PROVEN, result.notes)

    def test_one_bounded_repeat_is_safe(self):
        self.assertSafe(r"(a{1,5})b")

    def test_one_start_is_cheap_under_match(self):
        self.assertSafe(r"(a{1,5}){1,5}b", mode="match")

    def test_behind_word_boundaries_only_the_first_start_does_the_work(self):
        self.assertSafe(r"\b(a{1,5}){1,5}\b")
        run = _in_child(r"\b(a{1,5}){1,5}\b", 0, "search", "a" * 100_000 + "!")
        self.assertLess(run.cost, SLOWEST_EXPECTED_S)


class FixedBackreferenceTest(EngineCase):
    r"""A backreference to a group that always matches one fixed string is
    spelled as that string, so the attack prefix gets past it (for
    (a)\1(b+)+$ the prefix "ab" once never reached the pump, while
    "aab" + "b" * n + "!" hangs). The backreference is still reported as not
    analysed."""

    def test_the_prefix_repeats_the_groups_text(self):
        for pattern, prefix in ((r"(a)\1(b+)+$", "aab"), (r"(ab)\1(c+)+$", "ababc")):
            with self.subTest(pattern=pattern):
                result = self.assertExponential(pattern)
                self.assertEqual(result.pumps[0].prefix, prefix)
                self.assertIn("backreference \\1: what it matches depends on the input",
                              result.unsupported)
                self.assertAttackFails(pattern, result.pumps[0])

    def test_the_attack_is_proven_to_hang_in_cpython(self):
        result = check(r"(a)\1(b+)+$", 0, "search", prove=True, fix=False)
        self.assertIs(result.verdict, Verdict.HANGS_PROVEN, result.notes)

    def test_a_group_that_may_not_take_part_is_not_spelled_out(self):
        # (a)? can be skipped, and then \1 fails: "a" is not what \1 always reads
        for pattern in (r"(a)?\1(b+)+$", r"(a|b)\1(c+)+$", r"(?:(a)x)+\1(b+)+$"):
            with self.subTest(pattern=pattern):
                self.assertFalse(any("refers to a group" in note for note in analyse(pattern).notes))


class FuzzedShapesTest(EngineCase):
    """Static false safes the extended fuzzer found (bench/fuzz.json, cases
    by number), each fixed at its root and proven to hang in CPython."""

    def assertProven(self, pattern, flags, mode, budget_s=1.0):
        result = check(pattern, flags, mode, prove=True, fix=False, budget_s=budget_s)
        self.assertIs(result.verdict, Verdict.HANGS_PROVEN, result.notes)

    def test_a_separator_word_list_behind_a_lookbehind_guard_spans_the_separator(self):
        # case 1069: an atomic group elsewhere made the runs move together, and
        # the word spanning ", a" was only looked for when they move apart
        pattern = r"(?<![a-c])(?:[a-c]+-)*[a-c]+:a?|(?>bc){0,2}(?<![a-c])(?:[ab]+,)+[ab]+-"
        self.assertPolynomial(pattern, 2)
        self.assertProven(pattern, 0, "search")

    def test_a_chain_that_cannot_start_does_not_hide_one_that_can(self):
        # case 1114: the \w* chain sits behind bb(?<![a-c]), which nothing
        # passes; the longest chain on paper hid the one in (?!(a+)|...)
        pattern = r"(?=(?:bb)(?<![a-c])(\w*\s*){1,3}\w*-\d|(?!(a+)|\d{2,}^)a{2}?[a-c])"
        self.assertPolynomial(pattern, 2)
        self.assertProven(pattern, 0, "search")

    def test_a_large_fixed_cost_at_one_start_does_not_hide_a_quadratic_scan(self):
        # case 2288: the start before the c's splits them thousands of ways,
        # which at 32 and 64 pumps looked like linear growth
        pattern = r"(?:c)*+\A(\w{0,6}){1,5}a"
        self.assertPolynomial(pattern, 2, re.S)
        self.assertProven(pattern, re.S, "search")

    def test_nested_bounded_repeats_of_a_pair_blow_up_at_every_start(self):
        # case 1254: only "ab" * n makes ((?:ab){0,5}){2,6} split many ways
        for pattern in (r"((?:ab){0,5}){2,6}a\A((?:ab){1,2}){2,6}c", r"((?:ab){0,5}){2,6}c"):
            with self.subTest(pattern=pattern):
                pump = analyse(pattern).pumps[0]
                self.assertEqual((pump.kind, pump.prefix[:4]), (FINITE, "abab"))
                self.assertProven(pattern, 0, "search", budget_s=0.25)

    def test_a_loop_in_front_retries_nested_bounded_repeats_at_every_character(self):
        # cases 1477 (fullmatch, MULTILINE) and 1598 (match): the loop in front
        # gives back one character at a time, as re.search's scan would
        for pattern, flags, mode in (
                (r".{2,}(?:a{1,6}){2,5}!a{1,3}|(?<!b)(?:a{1,4}){1,2}c", re.M, "fullmatch"),
                (r"(?>[a-c]{2,}(.{1,5}){0,6}!(?>^(\w+ )+\w+|a|c)|^([ab]+\s+){1,3}[ab]+,a"
                 r"|(?:(?:ab){2,2}){0,4}!((?:ab){0,5}){0,5}b)c{0,2}", 0, "match")):
            with self.subTest(pattern=pattern):
                self.assertEqual(analyse(pattern, flags, mode).pumps[0].kind, FINITE)
                self.assertProven(pattern, flags, mode, budget_s=0.25)


class CoarseFallbackTest(EngineCase):
    r"""When the exact automaton runs out of the work limit with nothing
    found, counted repeats are analysed again as loops, so the pattern gets
    a finding for the prover to measure instead of no answer (the
    Wikipedia example (.*a){20} was "analysis budget exceeded" while
    (.*a){11} was proven)."""

    PATTERNS = (r"(.*a){20}", r"((a{0,9}){0,9}){0,9}b")

    def test_counted_repeats_too_large_to_unroll_still_get_a_finding(self):
        for pattern in self.PATTERNS:
            with self.subTest(pattern=pattern):
                result = analyse(pattern)
                self.assertTrue(result.pumps, result.notes)
                self.assertEqual(result.unsupported, ())
                self.assertIn(ambiguity.COARSE_NOTE, result.notes)
                verdict = check(pattern, 0, "search", prove=False, fix=False).verdict
                self.assertIsNot(verdict, Verdict.UNSUPPORTED)

    def test_the_coarse_findings_are_proven_to_hang_in_cpython(self):
        for pattern in self.PATTERNS:
            with self.subTest(pattern=pattern):
                result = check(pattern, 0, "search", prove=True, fix=False)
                self.assertIs(result.verdict, Verdict.HANGS_PROVEN, result.notes)

    def test_nothing_is_called_safe_on_the_coarse_model(self):
        # the pair search is cut short both times and finds nothing either time
        with mock.patch.object(ambiguity, "MAX_PRODUCT_STATES", 3):
            result = analyse(r"^(?:ab|cd)*$", mode="fullmatch")
        self.assertIn(BUDGET_EXCEEDED, result.unsupported)
        self.assertNotIn(ambiguity.COARSE_NOTE, result.notes)


class NeverSafeUnlessAnalysedTest(EngineCase):
    r"""A pattern with a backreference or a conditional is never SAFE (exit 0):
    it ends HANGS_PROVEN when a measured proof exists, else UNSUPPORTED
    (exit 3), even when the attacks tried stayed linear (((a+)+)\2 once
    printed SAFE while listing \2 as not analysed)."""

    PATTERNS = (r"((a+)+)\2", r"(?:(a)\1)+$", r"(?P<x>a+)+(?P=x)", r"(a)?(?(1)a|b)",
                r"(a+)+(?(1)a|b)", r"(a)(b)\2+\1")

    def test_backreferences_and_conditionals_never_end_safe(self):
        for pattern in self.PATTERNS:
            for mode in ("search", "fullmatch"):
                with self.subTest(pattern=pattern, mode=mode):
                    result = check(pattern, 0, mode, prove=True, fix=False)
                    self.assertIn(result.verdict, (Verdict.HANGS_PROVEN, Verdict.UNSUPPORTED))
                    self.assertTrue(result.unsupported)

    def test_the_command_line_exits_3_for_a_backreference_after_a_nested_loop(self):
        run = subprocess.run([sys.executable, "-m", "hangproof", "check", "--no-fix",
                              r"((a+)+)\2"], capture_output=True, text=True, timeout=120)
        self.assertEqual(run.returncode, 3, run.stdout)
        self.assertTrue(run.stdout.startswith("UNSUPPORTED"), run.stdout)

    def test_a_safe_result_with_an_unanalysed_part_becomes_unsupported(self):
        from hangproof.api import _never_safe_unless_analysed
        from hangproof.model import Result
        unanalysed = Result("x", 0, "search", Verdict.SAFE, unsupported=("backreference \\1",))
        self.assertIs(_never_safe_unless_analysed(unanalysed).verdict, Verdict.UNSUPPORTED)
        analysed = Result("x", 0, "search", Verdict.SAFE)
        self.assertIs(_never_safe_unless_analysed(analysed).verdict, Verdict.SAFE)


class SeverityTest(unittest.TestCase):
    """Every proven hang says how long an input it needed: severe at most
    1,000 characters, needs-long-input above (\\d+$ needs
    65,537 characters for 1 s and printed the same as a 24-character
    exponential blow-up). Verdicts and exit codes do not change."""

    @staticmethod
    def proven(chars):
        from hangproof.model import Proof, Pump, Result
        pump = Pump("polynomial", 2, "", "0", "!", "re.search retrying, then \\d+")
        proof = Proof("re.search", ((chars // 2, 0.3), (chars, 1.2)), True, "~n^2.0")
        return Result(r"\d+$", 0, "search", Verdict.HANGS_PROVEN, pumps=(pump,), proof=proof)

    def test_severity_follows_the_length_the_proof_needed(self):
        from hangproof.model import NEEDS_LONG_INPUT, SEVERE
        self.assertEqual((self.proven(1_000).severity, self.proven(1_000).attack_length),
                         (SEVERE, 1_000))
        self.assertEqual(self.proven(1_001).severity, NEEDS_LONG_INPUT)

    def test_only_a_proven_hang_has_a_severity(self):
        from dataclasses import replace
        unproven = replace(self.proven(10), verdict=Verdict.CAN_HANG)
        self.assertEqual((unproven.severity, unproven.attack_length), (None, None))

    def test_severity_is_in_the_json_and_the_first_line(self):
        from hangproof import report
        document = report.result_to_json(self.proven(65_537))
        self.assertEqual((document["severity"], document["attack_length"]),
                         ("needs-long-input", 65_537))
        first = report.render_text(self.proven(65_537)).splitlines()[0]
        self.assertIn("needs long input: about 65,537 characters", first)
        self.assertIn("severe:", report.render_text(self.proven(24)).splitlines()[0])

    def test_the_help_says_how_a_ci_gate_reads_the_severity(self):
        run = subprocess.run([sys.executable, "-m", "hangproof", "--help"],
                             capture_output=True, text=True, timeout=60)
        self.assertIn('"severity": "needs-long-input"', run.stdout)


class BoundedRepeatLabelTest(EngineCase):
    """A pump in a counted repeat too large to unroll grows only up to its
    bound: labelled as such, not as plain exponential."""

    PATTERN = "(?:a|b|c|d|e|f|g|h|i|j|k|l|m|n|o|p|ab|cd|ef){1,16}x"

    def test_the_pump_carries_the_repeat_bound(self):
        from hangproof import report
        pump = self.assertExponential(self.PATTERN).pumps[0]
        self.assertEqual(pump.bound, 16)
        result = check(self.PATTERN, 0, "search", prove=False, fix=False)
        self.assertIn("its loops repeat at most 16 times", report.render_text(result).splitlines()[0])
        self.assertEqual(report.result_to_json(result)["pumps"][0]["bound"], 16)

    def test_a_pump_in_an_unbounded_loop_has_no_bound(self):
        self.assertIsNone(self.assertExponential(r"^(a+)+$").pumps[0].bound)


class GrowthWordingTest(unittest.TestCase):
    def test_a_proof_run_stopped_at_the_limit_is_not_called_too_fast(self):
        # (?:[a-z]{0,16}[0-9]{0,16}){0,16}$ once said "too fast to fit"
        # about runs whose proof was killed at 10 s on 35 characters
        from hangproof.prove import describe_growth
        text = describe_growth("exponential", [], 2, stopped_at=10.0)
        self.assertTrue(text.startswith("not fitted: the proof run was stopped at the 10 s limit"),
                        text)
        self.assertNotIn("too fast", text)
        self.assertIn("too fast", describe_growth("exponential", [], 2))


class HostileProbeTest(EngineCase):
    """Hostile probes (a bounded blow-up under search, a literal's sweep claim) and the
    empty-sweep note."""

    def test_bounded_blow_up_under_search_is_proven_on_a_longer_input(self):
        # H3: the fixed 24-character attack took 0.93 s, under the budget,
        # while re.search on "a" * 100 ran past 60 s of CPU
        pattern = r"([a-z]{1,10}){1,10}!"
        pump = analyse(pattern).pumps[0]
        self.assertGreater(len(pump.prefix), 100)
        result = check(pattern, 0, "search", prove=True, fix=False)
        self.assertIs(result.verdict, Verdict.HANGS_PROVEN, result.notes)

    def test_a_counted_repeat_measured_linear_is_not_degree_2(self):
        # H4: (?:a|b){1000}c costs about 0.4 s of CPU at 100,000 characters,
        # doubling with the input: bounded work per start
        from hangproof.api import BOUNDED_AND_LINEAR
        result = check(r"(?:a|b){1000}c", 0, "search", prove=True, fix=False)
        self.assertIs(result.verdict, Verdict.SAFE, result.notes)
        self.assertTrue(any(note.startswith(BOUNDED_AND_LINEAR) for note in result.notes))

    def test_a_literal_claims_no_sweep_it_did_not_run(self):
        result = check("a" * 99_999, 0, "search", prove=True, fix=False)
        self.assertIs(result.verdict, Verdict.SAFE)
        self.assertFalse(any("measured sweep of 0" in note for note in result.notes), result.notes)

    def test_an_empty_sweep_says_it_ran_nothing(self):
        from hangproof.sweep import Sweep
        self.assertNotIn("found no growth", Sweep(0).note)


class MutationGapTest(EngineCase):
    """Fast tests for lines a mutation run reached with no quick test."""

    def test_a_spanning_word_is_found_through_an_atomic_group_statically(self):
        # fuzz case 1069: (?>bc) makes the runs move together, so the word
        # spanning the separator is checked in the product, not run by run
        pattern = r"(?<![a-c])(?:[a-c]+-)*[a-c]+:a?|(?>bc){0,2}(?<![a-c])(?:[ab]+,)+[ab]+-"
        pump = self.assertPolynomial(pattern, 2).pumps[0]
        self.assertIn(",", pump.pump)

    def _finder_that_stops(self, first_found, stop_reason):
        """A _PumpFinder.run that, the first time, finds first_found and stops
        with stop_reason, and the second time (the coarse try) finds a pump."""
        from hangproof.model import Pump
        calls = []

        def run(finder):
            calls.append(finder)
            if len(calls) == 1:
                finder.pumps.extend(first_found)
                raise ambiguity.BudgetExceeded(stop_reason)
            finder.pumps.append(Pump("exponential", None, "", "a", "!", "coarse"))
        return run

    def test_the_coarse_try_is_only_for_a_work_stop_with_nothing_found(self):
        from hangproof.model import Pump
        exact = Pump("polynomial", 2, "", "a", "!", "exact")
        for found, reason, expected in (([exact], "work", BUDGET_EXCEEDED),
                                        ([], "time", TIME_SAFETY_NET)):
            with self.subTest(reason=reason, found=bool(found)):
                with mock.patch.object(_PumpFinder, "run", self._finder_that_stops(found, reason)):
                    result = analyse(r"^(a+)+$")
                self.assertNotIn(ambiguity.COARSE_NOTE, result.notes)
                self.assertIn(expected, result.unsupported)
                self.assertEqual([pump.where for pump in result.pumps], [p.where for p in found])

    def test_a_pump_whose_work_does_not_grow_is_dropped_or_kept_without_error(self):
        # (?=.b) blocks every attack, so the work at 32, 64 and 128 pumps is
        # the same: the second look must not take the logarithm of zero
        result = self.assertExponential(r"(?=.b)(a|a)+$", mode="fullmatch")
        self.assertTrue(any("as a static finding" in note for note in result.notes))


class WhyTest(EngineCase):
    """Every pump the analysis finds says why it hangs, on the pattern: the
    readings of the pump string the automaton holds, with spans of the regex
    as Python's parser reads it (what the page highlights)."""

    def why(self, pattern, mode="search"):
        pump = analyse(pattern, 0, mode).pumps[0]
        self.assertIsNotNone(pump.why, pump)
        return pump.why

    @staticmethod
    def texts(why, reading):
        return [why.pattern[s:e] if (s, e) != (None, None) else None
                for s, e in (span or (None, None) for span in reading.spans)]

    def test_nested_plus_reads_the_pump_in_one_round_or_as_a_new_round(self):
        why = self.why(r"^(a+)+$")
        self.assertIn("inside one round or as a new round", why.text)
        self.assertEqual([why.pattern[s:e] for s, e in why.loops], ["(a+)+"])
        self.assertEqual(len(why.readings), 2)
        self.assertEqual([self.texts(why, r) for r in why.readings], [["a"], ["a"]])
        restarted = [why.pattern[s:e] for r in why.readings for s, e in r.restarts]
        self.assertEqual(sorted(restarted), ["(a+)+", "a+"])

    def test_a_word_loop_with_an_optional_space_names_its_loop(self):
        why = self.why(r"^(\w+\s?)*$")
        self.assertIn(r"(\w+\s?)*", why.text)
        self.assertEqual(len(why.readings), 2)
        self.assertNotEqual(why.readings[0], why.readings[1])

    def test_trailing_spaces_under_search_are_read_from_every_start(self):
        why = self.why(r"\s+$")
        self.assertTrue(why.text.startswith("re.search tries every start"), why.text)
        self.assertEqual([self.texts(why, r) for r in why.readings], [[r"\s"]])

    def test_three_stars_each_take_the_run(self):
        why = self.why(r"a*a*a*b", "match")
        self.assertIn("between 3 loops", why.text)
        spans = {reading.spans for reading in why.readings}
        self.assertEqual(len(spans), 3, "each loop reads the pump at its own place")

    def test_the_kelvin_sign_is_shown_as_itself(self):
        why = self.why("(?i)^(k|\u212a\u212a)*$")
        letters = [self.texts(why, r) for r in why.readings]
        self.assertNotEqual(letters[0], letters[1])
        self.assertIn("\u212a", "".join(letters[0] + letters[1]))

    def test_the_json_gives_spans_into_the_pattern(self):
        from hangproof import report
        result = check(r"^(a+)+$", 0, "search", prove=False, fix=False)
        why = report.result_to_json(result)["pumps"][0]["why"]
        self.assertEqual(set(why), {"pattern", "as_parsed", "pump", "loop_spans", "readings",
                                    "text"})
        for reading in why["readings"]:
            self.assertEqual([step["char_index"] for step in reading], list(range(len(why["pump"]))))
            for step in reading:
                start, end = step["pattern_span"]
                self.assertEqual(why["pattern"][start:end], "a")
        self.assertIn("why      ", report.render_text(result))

    def test_a_fixed_attack_has_no_readings_to_show(self):
        self.assertIsNone(analyse("a?" * 20 + "a" * 20, 0, "fullmatch").pumps[0].why)

    def test_rendering_with_spans_writes_the_same_text(self):
        for pattern in (r"^(a+)+$", r"(?i)(?=a)(b|c{2,5})*?(?(1)x|y)\1", r"[^a-c]+(?<!x)\Z"):
            with self.subTest(pattern=pattern):
                root = parse(pattern).root
                text, _ = syntax.source_spans(root)
                self.assertEqual(text, render(root))


class WhyWordingTest(EngineCase):
    """A hostile pass on the why line: each sentence says what the
    readings really show."""

    def text(self, pattern, mode="search"):
        why = analyse(pattern, 0, mode).pumps[0].why
        self.assertIsNotNone(why, pattern)
        return why.text

    def test_rounds_that_split_differently_are_shown_split(self):
        # W1: (?:a{2}|a{3})*b reads the run as 2+2+3 or 2+3+2, no empty path involved
        for pattern, mode in ((r"(?:a{2}|a{3})*b", "match"), (r"(?:ab|a|ba)*c", "search")):
            with self.subTest(pattern=pattern):
                text = self.text(pattern, mode)
                self.assertIn("split into rounds as", text)
                self.assertNotIn("empty", text)

    def test_an_inner_loop_starting_again_is_not_called_an_empty_path(self):
        self.assertNotIn("reads nothing", self.text(r"(?:\s*,\s*)*!"))

    def test_the_number_of_ways_is_a_lower_bound_counted_from_the_readings(self):
        # W2: ((((a+)+)+)+)+$ grows x5.5 per a; five loops can start a round
        text = self.text(r"((((a+)+)+)+)+$")
        self.assertIn("at least 5 ways", text)
        self.assertIn("multiplies the ways by at least 5", text)
        self.assertNotIn("doubles", self.text(r"^(a+)+$"))

    def test_a_position_with_no_single_place_is_spelled_from_the_pump(self):
        # W3: the k of kb and the Kelvin sign's K share the b
        text = self.text("(?i)^(?:\u212ab|kb)+$")
        self.assertIn("as kb or as \u212ab", text)
        self.assertNotIn("k?", text)

    def test_the_loop_named_is_the_one_the_run_goes_round(self):
        # W4: \w+ cannot read "\n"; the run goes round (\w+\s+)*
        self.assertIn(r"from each start (\w+\s+)* reads", self.text(r"\b(\w+\s+)*\w+\."))

    def test_a_pattern_python_rewrites_is_labelled_with_its_flags(self):
        # W5: the spans are in CPython's reading, which the line says
        why = analyse(r"(a|a)*$", 0, "fullmatch").pumps[0].why
        self.assertTrue(why.as_parsed)
        self.assertIn("as CPython parses it", why.text)
        self.assertIn("re.IGNORECASE", self.text("(?i)^(k|\u212a\u212a)*$"))
        self.assertFalse(analyse(r"^(a+)+$").pumps[0].why.as_parsed)

    def test_long_pumps_and_loops_are_cut_in_the_line(self):
        # W6: a long alternative made a line of thousands of characters
        text = self.text("(?:" + "x" * 100 + "|a|a)*$", "fullmatch")
        self.assertLess(len(text), 500)
        self.assertIn("… (", text)


class WhyWordingAgainTest(EngineCase):
    """A second probe of the why line: columns, the pump's own length, spaces, flags."""

    def text(self, pattern, mode="search", flags=0):
        why = analyse(pattern, flags, mode).pumps[0].why
        self.assertIsNotNone(why, pattern)
        return why

    def test_two_halves_that_would_read_alike_name_their_columns(self):
        # N1: "starts a new round of (?:a|a?)+ or starts a new round of (?:a|a?)+"
        for pattern in (r"(?:a|a?)+b", r"(?:(?!b)a|a)*b"):
            with self.subTest(pattern=pattern):
                text = self.text(pattern, "match").text
                if " or " in text:
                    way = text.split(": ", 1)[1].split("; each extra")[0]
                    halves = way.split(", ", 1)[-1].split(" or ")
                    self.assertNotEqual(halves[0].strip(), halves[-1].strip(), text)

    def test_a_cut_pump_says_its_own_length(self):
        # N2: the length counted the quotes and escapes of repr
        why = self.text("(?:" + "x" * 100 + "|a|a)*$", "fullmatch")
        self.assertIn(f"({len(why.pump):,} characters)", why.text)

    def test_spaces_in_round_splits_are_visible(self):
        # N4b: ", |  " could not be read
        text = self.text(r"(?:\s*,\s*)*!").text
        self.assertNotIn("|  ", text)
        if "split into rounds" in text:
            self.assertIn("\u2423", text)

    def test_flags_given_apart_are_named(self):
        # N4c: --flags i, not inline: the Kelvin sign reads as k only under IGNORECASE
        self.assertIn("re.IGNORECASE", self.text("^(k|\u212a\u212a)*$", flags=re.I).text)

    def test_two_loops_written_alike_are_told_apart_by_column(self):
        # N4d: (\d+\.)*\d+x has two loops written \d+
        for pattern in (r"(\d+\.)*\d+x", r"(?:\w+\.)*\w+@"):
            with self.subTest(pattern=pattern):
                self.assertIn("at column", self.text(pattern).text)


class AnchorInLookaroundTest(EngineCase):
    r"""Anchors inside lookarounds under each flag: the demo once
    called (?<!^\s)^\s*\#.*$ with re.MULTILINE safe, and it hangs on " \n" * n:
    "\n" * n fails the lookbehind at every start and " " * n passes ^ at one,
    so the pump must be spelled with both characters."""

    CASES = ((r"(?<!^\s)^\s*\#.*$", re.M), (r"(?<=^\s)\s*x", re.M), (r"(?<!\A\s)^\s*x", re.M),
             (r"(?=^\s)\s*x", re.M), (r"(?<!$\s)\s*x", re.M), (r"(?<!\b\w)\w*x", 0),
             (r"(?<!^.)^.*x", re.M | re.S))

    def test_each_is_quadratic_with_an_attack_that_fails(self):
        for pattern, flags in self.CASES:
            with self.subTest(pattern=pattern, flags=flags):
                result = self.assertPolynomial(pattern, 2, flags)
                self.assertAttackFails(pattern, result.pumps[0], flags)

    def test_the_multiline_comment_pattern_is_proven_to_hang(self):
        result = check(r"(?<!^\s)^\s*\#.*$", re.M, "search", prove=True, fix=False)
        self.assertIs(result.verdict, Verdict.HANGS_PROVEN, result.notes)
        self.assertNotIn("measured sweep", result.pumps[0].where)


class UnfinishedSweepTest(unittest.TestCase):
    """SAFE never stands on a sweep that did not finish."""

    def test_an_unfinished_sweep_withdraws_safe(self):
        from hangproof import api, sweep
        unfinished = sweep.Sweep(3, finished=False)
        with mock.patch.object(sweep, "sweep", return_value=unfinished):
            result = api.check(r"^[a-z]+$", 0, "search", prove=True, fix=False)
        self.assertIs(result.verdict, Verdict.UNSUPPORTED)
        self.assertIn(api.SWEEP_UNFINISHED, result.unsupported)
        self.assertIn("did not finish", " ".join(result.notes))

    def test_a_finished_sweep_keeps_safe(self):
        from hangproof import api, sweep
        with mock.patch.object(sweep, "sweep", return_value=sweep.Sweep(3)):
            result = api.check(r"^[a-z]+$", 0, "search", prove=True, fix=False)
        self.assertIs(result.verdict, Verdict.SAFE)

    def test_modes_left_unswept_are_not_called_safe(self):
        from hangproof import api, prove
        spent = mock.MagicMock()
        spent.in_time.return_value = False
        with mock.patch.object(prove, "CpuAllowance", return_value=spent):
            result = api.check_worst(r"^[a-z]+$", 0, api.MODES, prove=True, fix=False)
        self.assertIs(result.verdict, Verdict.UNSUPPORTED)

    def test_the_demo_never_shows_safe_for_an_unfinished_measurement(self):
        from web import worker
        static = check(r"^[a-z]+$", 0, "search", prove=False, fix=False)
        request = {"pattern": r"^[a-z]+$", "mode": "search", "budget_s": 1.0, "measure_s": 30}
        self.assertIs(worker._unfinished(static, request).verdict, Verdict.UNSUPPORTED)


class MixedSpellingFalseSafeTest(EngineCase):
    r"""False SAFEs found by hostile probing: a pump spelled with one
    character cannot satisfy an anchor or a boundary on its loop, so the
    work looked linear; the runs need two characters (" \n", " a")."""

    CASES = ((r"(?<!^\s)^\s*\#.*$", re.M, "search"),
             (r"$(?:(?<![\s#])[\s\S]*^){2,}x", re.M, "search"),
             (r"(?<!\b).*\b.*\n", re.I, "fullmatch"),
             (r".*\b.*\n", 0, "match"),
             (r"(?<!\B).*$\Z", re.M, "search"),
             (r"\b(?:\s|#)*\s(?!\b)\s*\Z", 0, "search"),
             (r"(?<=^)(?!\s*$)^[\s\S]*\b.*$", re.I | re.M, "fullmatch"),
             (r"(?<=\b)^.*?x\n*\n", re.M | re.S, "search"),
             (r"(?<![ \t])\A.*\b\s*\s*\Z", re.I | re.M, "match"))

    def test_each_is_found_by_the_analysis(self):
        for pattern, flags, mode in self.CASES:
            with self.subTest(pattern=pattern):
                result = analyse(pattern, flags, mode)
                self.assertTrue(result.pumps, result.notes)

    def test_each_is_proven_to_hang(self):
        for pattern, flags, mode in self.CASES:
            with self.subTest(pattern=pattern):
                result = check(pattern, flags, mode, prove=True, fix=False)
                self.assertIs(result.verdict, Verdict.HANGS_PROVEN, result.notes)

    def test_a_dropped_pump_says_how_many_spellings_were_tried(self):
        notes = " ".join(analyse(r"(?<!^\s)^\s*\#.*$", re.M).notes)
        self.assertNotIn("however it is spelled", notes)


class DeterministicVerdictTest(unittest.TestCase):
    r"""(?<!\b).*\b.*! under re.match once read SAFE in 8 of 24 checks
    on E2B. The analysis spelled its pump "!_", whose "!" lets the match
    succeed; " a" * n hangs. The same verdict, three times in a row."""

    def test_the_same_verdict_three_times(self):
        verdicts = [check(r"(?<!\b).*\b.*!", 0, "match", prove=True, fix=False).verdict
                    for _ in range(3)]
        self.assertEqual(verdicts, [Verdict.HANGS_PROVEN] * 3)

    def test_the_analysis_finds_it_without_the_sweep(self):
        pumps = analyse(r"(?<!\b).*\b.*!", 0, "match").pumps
        self.assertTrue(pumps)
        self.assertNotIn("!", pumps[0].pump)


class LookaheadAttackTest(unittest.TestCase):
    """A lookahead on the path to the pump must be
    satisfied by the attack too. (?=.*b)(a+)+$ was 'needs-long-input' on
    'a' * 57,110 + '!' while 'a' * 30 + 'b' hangs; (?=a{0,9999}b)(a+)+$
    gave HANGS in one run and CAN_HANG in the next. Each check three times."""

    def assertSevereEveryTime(self, pattern):
        for _ in range(3):
            result = check(pattern, 0, "search", prove=True, fix=False)
            self.assertIs(result.verdict, Verdict.HANGS_PROVEN, result.notes)
            self.assertEqual(result.severity, "severe", result.proof)

    def test_the_ending_satisfies_the_lookahead(self):
        pump = analyse(r"(?=.*b)(a+)+$").pumps[0]
        self.assertEqual((pump.kind, pump.suffix), ("exponential", "b"))
        self.assertSevereEveryTime(r"(?=.*b)(a+)+$")

    def test_a_long_bounded_lookahead_is_a_severe_exponential_hang(self):
        self.assertSevereEveryTime(r"(?=a{0,9999}b)(a+)+$")
        result = check(r"(?=a{0,9999}b)(a+)+$", 0, "search", prove=True, fix=False)
        self.assertEqual(result.pumps[0].kind, "exponential")
        self.assertTrue(result.proof.growth.startswith("x2"), result.proof.growth)

    def test_a_short_bounded_lookahead_hangs_on_repeated_tries(self):
        # 'a' * 20 + 'b' costs 0.3 s; re.search tries it again at every copy
        self.assertSevereEveryTime(r"(?=a{0,20}b)(a+)+$")


class FinalPolishTest(EngineCase):
    """A bounded blow-up is labelled finite, and a proven hang does not carry
    a note that no failing ending exists."""

    def test_counted_loops_make_a_finite_blow_up(self):
        from hangproof import report
        result = check(r"^(a?){25}a{25}$", 0, "match", prove=False, fix=False)
        self.assertEqual(result.pumps[0].bound, 625)
        first = report.render_text(result).splitlines()[0]
        self.assertIn("finite blow-up: its loops repeat at most 625 times", first)
        self.assertIn("the work is fixed by the pattern", result.pumps[0].why.text)

    def test_a_proven_hang_has_no_note_that_nothing_makes_it_fail(self):
        result = check(r"(a|ab|b)*$", 0, "search", prove=True, fix=False)
        self.assertIs(result.verdict, Verdict.HANGS_PROVEN)
        self.assertFalse(any(note.startswith("no prefix and suffix") for note in result.notes),
                         result.notes)


class MultilineEndTest(EngineCase):
    r"""Under MULTILINE, $ matches before every newline. re.search with
    (?m)^\s*$ on newlines then succeeds at the first start after the first
    newline whatever follows, so the later starts the chain "re.search
    retrying, then \s*" needs are never tried. Spelled with spaces, ^ stops
    every later start at once. Neither spelling is a pump."""

    def test_blank_line_pattern_is_safe_under_search(self):
        self.assertSafe(r"(?m)^\s*$")

    def test_blank_line_pattern_with_the_multiline_flag_is_safe(self):
        self.assertSafe(r"^\s+$", re.MULTILINE)

    def test_blank_line_pattern_is_safe_in_every_mode(self):
        for mode in ("search", "match", "fullmatch"):
            with self.subTest(mode=mode):
                self.assertSafe(r"(?m)^\s+$", mode=mode)

    def test_blank_line_pattern_really_runs_fast_on_newlines(self):
        # the attack the old report gave, and the same after a lead that ^ rejects
        for subject in ("\n" * 100_000 + " !", "!" + "\n" * 100_000 + " !"):
            with self.subTest(subject=subject[:3]):
                run = _in_child(r"(?m)^\s*$", 0, "search", subject)
                self.assertLess(run.cost, SLOWEST_EXPECTED_S)

    def test_nested_plus_after_a_multiline_caret_is_still_exponential(self):
        result = self.assertExponential(r"(?m)^(\s+)+x")
        self.assertAttackFails(r"(?m)^(\s+)+x", result.pumps[0])

    def test_trailing_spaces_before_a_multiline_end_are_still_quadratic(self):
        result = self.assertPolynomial(r"(?m)\s+$", 2)
        self.assertAttackFails(r"(?m)\s+$", result.pumps[0])

    def test_a_newline_spelling_that_fails_keeps_the_scan_in_the_chain(self):
        # (?m)^\s*\S: every start after a newline reads the rest before \S fails
        result = self.assertPolynomial(r"(?m)^\s*\S", 2)
        self.assertAttackFails(r"(?m)^\s*\S", result.pumps[0])


def _keywords(count, seed=1):
    """count distinct made-up words of 3 to 10 letters, the same on every run."""
    rng, words = random.Random(seed), set()
    while len(words) < count:
        words.add("".join(rng.choice("abcdefghijklmnopqrstuvwxyz")
                          for _ in range(rng.randint(3, 10))))
    return sorted(words)


class KeywordListTest(EngineCase):
    r"""Alternations of plain words (keyword lists) are built as a prefix tree
    whose common endings are shared too, so 150 builtin names or 3,000
    keywords finish well inside the work limit with the right verdict
    (both once ran out of the limit)."""

    BUILTIN_NAMES = sorted(name for name in dir(builtins) if not name.startswith("_"))[:150]
    QUARTER_OF_THE_LIMIT = DEFAULT_WORK_LIMIT // 4

    def assertSafeWithin(self, pattern, work_limit):
        result = analyse(pattern, work_limit=work_limit)
        self.assertEqual((result.pumps, result.unsupported), ((), ()), pattern[:60])

    def test_words_share_their_beginnings_and_endings(self):
        # E r r o r once (KeyError's E has the same future as Error's), K e y, V a l u e
        automaton = build(parse("(?:Error|KeyError|ValueError)"), search=False,
                          budget=Budget(10**6, 10.0))
        self.assertEqual(len(automaton.positions), 1 + 5 + 3 + 5)

    def test_a_letter_that_ends_a_word_is_not_shared_with_one_that_does_not(self):
        # the "a" of "ca" ends a word and the first "a" of "ab" does not: a, b, c, a
        automaton = build(parse("(?:ab|cab|ca)"), search=False, budget=Budget(10**6, 10.0))
        self.assertEqual(len(automaton.positions), 1 + 4)

    def test_a_pattern_without_a_loop_skips_the_pump_searches(self):
        searched = AssertionError("the pair search ran on a pattern without a loop")
        with mock.patch.object(_PumpFinder, "_exponential_within_share", side_effect=searched):
            result = analyse(r"\b(?:foo|bar|baz)\b")
        self.assertEqual((result.pumps, result.unsupported), ((), ()))

    def test_a_loop_of_150_builtin_names_is_safe_within_a_quarter_of_the_limit(self):
        self.assertSafeWithin("^(?:" + "|".join(self.BUILTIN_NAMES) + ")+$",
                              self.QUARTER_OF_THE_LIMIT)

    def test_3000_keywords_between_word_boundaries_are_safe_within_a_quarter_of_the_limit(self):
        self.assertSafeWithin(r"\b(?:" + "|".join(_keywords(3000)) + r")\b",
                              self.QUARTER_OF_THE_LIMIT)

    def test_a_loop_of_3000_words_that_cannot_be_split_two_ways_is_safe(self):
        words = ["".join(letters) for letters in itertools.product("bdfgklmn", repeat=4)][:3000]
        self.assertSafeWithin("^(?:" + "|".join(words) + ")+$", self.QUARTER_OF_THE_LIMIT)

    def test_disjoint_words_in_a_loop_are_safe(self):
        self.assertSafe(r"^(?:foo|bar)+$")
        self.assertSafe(r"^(?:abc|abd|ab)+$")

    def test_words_that_split_two_ways_in_a_loop_are_exponential(self):
        for pattern in (r"^(?:a|ab|b)+$", r"^(?:ab|a|ba)+$", r"^(?:[ab]c|ac)+$"):
            with self.subTest(pattern=pattern):
                result = self.assertExponential(pattern)
                self.assertAttackFails(pattern, result.pumps[0])

    def test_a_word_listed_twice_still_has_two_parses(self):
        result = self.assertExponential(r"^(?:foo|foo)+$")
        self.assertAttackFails(r"^(?:foo|foo)+$", result.pumps[0])

    def test_overlapping_words_among_3000_still_flag(self):
        words = ["".join(letters) for letters in itertools.product("bdfgklmn", repeat=4)][:3000]
        pattern = "^(?:" + "|".join(words + ["ab", "a", "b"]) + ")+$"
        result = self.assertExponential(pattern)
        self.assertAttackFails(pattern, result.pumps[0])

    def test_a_loop_of_3000_made_up_keywords_gets_a_verdict(self):
        # random words do split two ways (one word is two others put together)
        pattern = "^(?:" + "|".join(_keywords(3000)) + ")+$"
        result = self.assertExponential(pattern)
        self.assertAttackFails(pattern, result.pumps[0])


if __name__ == "__main__":
    unittest.main()
