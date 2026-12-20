"""Behaviour that mutation testing (bench/mutation.py) showed no other test pinned.

Each test here kills a mutant that survived the quick tier: the comment above
it names the line and the change. They are the edges a reader would check by
hand (a boundary value, an error path), written down once.
"""
import math
import os
import re
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from re import _constants as C

from bench.mutation import MUTATION_COPY_ENV
from hangproof import api, prove, report
from hangproof.ambiguity import analyse
from hangproof.budget import Budget
from hangproof.fix import (NOT_MEASURED, WORK_LIMIT, FixSearch, _Choice, _stopped,
                           _try_candidates, suggest)
from hangproof.fix.rules import (alternation_rewrite, collapse_rewrite, combined_rewrite,
                                 possessive_rewrite)
from hangproof.firstchars import FirstSets
from hangproof.fix.tree import alternatives_of, flatten_groups
from hangproof.fix.verify import OutOfWork, Residual, Verifier, _static_label, _visible
from hangproof.fix.writer import write_node, write_pattern
from hangproof.model import (EXPONENTIAL, FINITE, POLYNOMIAL, Fix, FixStep, Proof, Pump, Result,
                             Verdict)
from hangproof.generate import sample
from hangproof.prove import ChildMatcher, MatchRun, describe_growth
from hangproof.scan import scan
from hangproof.sweep import (EXPONENTIAL_CHARS, MAX_CHARS, Attack, _extended, _pump_of,
                             _Screened)
from hangproof.sre_tree import parse_tree
from hangproof.syntax import CharSet, in_category, is_word_char
from tests.test_cli import run_main, stub_pipeline


class CommandLineErrorTest(unittest.TestCase):
    # __main__._budget_seconds: dropping the raise for a non-number.
    def test_a_budget_that_is_not_a_number_is_a_usage_error_naming_it(self):
        with ExitStack() as stack:
            stub_pipeline(stack)
            code, _, stderr = run_main("check", "a", "--budget", "soon")
        self.assertEqual(code, 2)
        self.assertIn("not a number of seconds: 'soon'", stderr)


class StaysLinearBoundaryTest(unittest.TestCase):
    # api._stays_linear: "later < NOISE_FLOOR_S" -> "<=".
    def test_a_longest_run_of_exactly_the_noise_floor_is_timed_so_its_growth_counts(self):
        # 1 ms is the first time the prover trusts: a run of exactly that long
        # is compared with the run at half the length, and x4 is not linear.
        curve = ((50_000, prove.NOISE_FLOOR_S / 4), (100_000, prove.NOISE_FLOOR_S))
        self.assertFalse(api._stays_linear(Proof("re.search", curve, False, "")))

    def test_a_longest_run_under_the_noise_floor_is_too_fast_to_grow(self):
        curve = ((50_000, prove.NOISE_FLOOR_S / 4), (100_000, prove.NOISE_FLOOR_S / 2))
        self.assertTrue(api._stays_linear(Proof("re.search", curve, False, "")))


class AsciiDigitTest(unittest.TestCase):
    # syntax.in_category: '"0" <= ch' -> '"0" < ch' (and the same at "9").
    def test_ascii_digits_include_both_ends_and_nothing_beside_them(self):
        for ch, expected in (("0", True), ("9", True), ("/", False), (":", False),
                             ("\u0663", False), ("a", False)):
            with self.subTest(ch=ch):
                self.assertEqual(in_category("digit", ch, ascii_only=True), expected)

    # syntax.is_word_char: "ch.isascii() and (...)" -> "or".
    def test_under_ascii_an_accented_letter_is_not_a_word_character(self):
        self.assertFalse(is_word_char("\u00e9", ascii_only=True))
        self.assertTrue(is_word_char("\u00e9", ascii_only=False))

    # syntax.CharSet.sample_points: range(item[1], item[2] + 1) with either
    # index or the + 1 moved.
    def test_every_member_of_a_short_range_brings_its_case_variants(self):
        charset = CharSet((("range", ord("a"), ord("c")),), False, True, False, "[a-c]")
        self.assertIn(ord("B"), charset.sample_points())



class BudgetPortionTest(unittest.TestCase):
    # budget.Budget.portion: dropping "self.work_limit = saved".
    def test_a_portion_limits_the_block_and_gives_the_rest_back_after_it(self):
        budget = Budget(1_000, 60.0)
        budget.spend(200)
        with budget.portion(0.25):
            self.assertEqual(budget.work_limit, 400)   # 200 used + a quarter of the 800 left
        self.assertEqual(budget.work_limit, 1_000)


class FixChoiceTest(unittest.TestCase):
    """fix._Choice, the ranking of the rewrites a fix search has seen."""

    def fix(self, pattern):
        return Fix(pattern, "test", 0.0001, 3_000, 0)

    # _Choice.offer_unmeasured: "if self.best is None" negated.
    def test_a_measured_fix_is_not_replaced_by_one_the_deadline_left_unmeasured(self):
        choice = _Choice()
        choice.offer_verified(self.fix("measured"), Residual("safe", 0.0, 0))
        choice.offer_unmeasured(self.fix("unmeasured"))
        self.assertEqual(choice.best.pattern, "measured")

    def test_an_unmeasured_fix_is_kept_when_there_is_nothing_better(self):
        choice = _Choice()
        choice.offer_unmeasured(self.fix("unmeasured"))
        self.assertEqual((choice.best.pattern, choice.best.residual), ("unmeasured", NOT_MEASURED))

    # _Choice.__init__: dropping "self.best_residual = None" (no quick test
    # reached a verified fix end to end before this one).
    def test_a_nested_repeat_gets_a_verified_exact_fix_end_to_end(self):
        fix = suggest(r"(a+)+b", 0, "match", [Pump(EXPONENTIAL, None, "", "a", "!", "test")],
                      samples=2_500)
        self.assertTrue(fix is not None and fix.verified, fix)
        self.assertEqual(fix.pattern, "(a+)b")   # the first rewrite whose residual is safe


class StoppedSearchTest(unittest.TestCase):
    # fix._stopped: the fix that carries the stop note replaced by None.
    def test_a_fix_found_before_the_limit_says_the_search_was_cut_short(self):
        cut = _stopped(FixSearch(Fix("a", "collapse", 0.0, 3_000, 0), stopped_by=WORK_LIMIT,
                                 work_limit=10))
        self.assertTrue(cut.fix.how.startswith("collapse; fix search stopped at its work limit"))
        self.assertIsNone(_stopped(FixSearch(None, stopped_by=WORK_LIMIT)).fix)

    # fix._try_candidates: dropping "choice.offer_unmeasured(fix)" when the
    # limit strikes while a verified rewrite's residual is being measured.
    def test_a_verified_rewrite_whose_residual_the_limit_cut_off_is_kept(self):
        class StoppingVerifier:
            """Verifies every candidate, then runs out of work measuring its residual."""
            pattern = "(a+)+b"

            def check(self, candidate, steps):
                return Fix(candidate, "rule", 0.0, 3_000, 0)

            def residual(self, candidate):
                raise OutOfWork()

        choice = _Choice()
        with self.assertRaises(OutOfWork):
            _try_candidates(parse_tree("(a+)+b", 0), "match", StoppingVerifier(), choice)
        self.assertEqual(choice.best.residual, NOT_MEASURED)


class RewriteRuleEdgeTest(unittest.TestCase):
    # fix.rules.combined_rewrite: "len(applied) < 2" -> "<= 2".
    def test_two_exact_rules_in_turn_make_a_combined_rewrite(self):
        tree = parse_tree(r"(a+)+b", 0)
        rewrite = combined_rewrite(tree, "match")
        self.assertEqual(write_pattern(rewrite.items, tree), "(a++)b")
        self.assertEqual([step.rule for step in rewrite.steps], ["nested repeat", "possessive"])

    # fix.rules.collapse._fold_optionals_between_stars: "index += 1" -> "+= 2".
    def test_an_optional_between_two_runs_is_folded_wherever_it_starts(self):
        for pattern, folded in ((r"\s*#?\s*$", r"\s*(?:\#\s*)?$"), (r"x\s*#?\s*$", r"x\s*(?:\#\s*)?$")):
            with self.subTest(pattern=pattern):
                tree = parse_tree(pattern, 0)
                self.assertEqual(write_pattern(collapse_rewrite(tree).items, tree), folded)

    # fix.rules.alternation: "strings is None or len(strings) < 2 or not all(strings)",
    # "or" -> "and". An empty alternative ends re's loop, which the rule's
    # proof does not cover, so the alternation is left alone.
    def test_an_alternation_with_an_empty_alternative_is_left_alone(self):
        self.assertIsNotNone(alternation_rewrite(parse_tree(r"(?:a|aa)+b", 0)))
        self.assertIsNone(alternation_rewrite(parse_tree(r"(?:a|aa|)+b", 0)))



class RewriteThroughGroupsTest(unittest.TestCase):
    # fix.rules.possessive: the rewrite of a group's and an atomic group's body
    # replaced by None.
    def test_possessive_reaches_inside_groups_and_atomic_groups(self):
        for pattern, expected in ((r"(a+)b", r"(a++)b"), (r"(?>a*)b", r"(?>a*+)b"),
                                  (r"(?i:a+)b", r"(?i:a++)b")):
            with self.subTest(pattern=pattern):
                tree = parse_tree(pattern, 0)
                self.assertEqual(write_pattern(possessive_rewrite(tree).items, tree), expected)


class PatternWriterTest(unittest.TestCase):
    # fix.writer.write_node: dropping the raise for a node it cannot write.
    def test_a_node_it_cannot_write_is_an_error_not_empty_text(self):
        with self.assertRaises(ValueError):
            write_node(C.FAILURE, None, {})

    # fix.writer._escape: "code <= 0xFF" -> "code <= 0xFE".
    def test_the_last_latin_1_character_is_a_two_digit_escape(self):
        for ch, written in (("\u00ff", "\\xff"), ("\u0100", "\\u0100")):
            with self.subTest(ch=ch):
                tree = parse_tree(ch, 0)
                self.assertEqual(write_pattern(tree.items, tree), written)


class FixVerifiedTest(unittest.TestCase):
    # model.Fix.verified: "agreed > 0" -> "agreed > 1".
    def test_one_agreeing_string_and_no_disagreement_is_verified(self):
        self.assertTrue(Fix("a", "test", 0.0, 1, 0).verified)
        self.assertFalse(Fix("a", "test", 0.0, 0, 0).verified)


class VerifierTest(unittest.TestCase):
    PUMP = Pump(EXPONENTIAL, None, "", "a", "!", "test")
    COLLAPSE = (FixStep("nested repeat", "(a+)+", "(a+)", "", True),)

    # fix.verify.Verifier.check: its verified Fix replaced by None, and the
    # check of each further call shape inverted.
    def test_a_check_that_holds_names_every_call_it_was_verified_for(self):
        with ChildMatcher() as child:
            verifier = Verifier(r"(a+)+b", 0, "match", (self.PUMP,), 2_500, 0, 200, child)
            fix = verifier.check(r"(a+)b", self.COLLAPSE)
        self.assertTrue(fix.verified, fix.how)
        self.assertEqual(fix.verified_for[0], "match")
        self.assertIn("search", fix.verified_for)

    # fix.verify.Verifier.residual: the residual of a rewrite the analysis
    # cannot finish replaced by None.
    def test_a_rewrite_with_a_backreference_has_an_unanalysed_residual_with_a_time(self):
        with ChildMatcher() as child:
            verifier = Verifier(r"(a+)+b", 0, "match", (self.PUMP,), 50, 0, 200, child)
            residual = verifier.residual(r"(a)\1+b")
        self.assertTrue(residual.text.startswith("not fully analysed"), residual.text)
        self.assertEqual(residual.degree, math.inf)


class RepeatLimitBoundaryTest(unittest.TestCase):
    # nfa.REPEAT_EXPANSION_LIMIT = 16 and REQUIRED_COPIES_LIMIT = 128 moved by one.
    def test_bounds_up_to_16_are_unrolled_and_17_is_not(self):
        self.assertFalse(any("bounds above 16" in note for note in analyse(r"a{2,16}b").notes))
        self.assertTrue(any("bounds above 16" in note for note in analyse(r"a{2,17}b").notes))

    def test_up_to_128_required_copies_are_kept_and_129_are_cut(self):
        self.assertFalse(any("more than 128" in note for note in analyse(r"x(?:ab){128,}").notes))
        self.assertTrue(any("more than 128" in note for note in analyse(r"x(?:ab){129,}").notes))


class ReportDisplayTest(unittest.TestCase):
    # report.MAX_PATTERN_DISPLAY_CHARS = 200 moved by one.
    def test_a_pattern_literal_of_200_characters_is_shown_whole_and_201_are_cut(self):
        quotes = len(report.python_literal("a")) - 1
        whole = report.python_literal("a" * (200 - quotes))
        self.assertEqual(len(whole), 200)
        self.assertEqual(report._display_literal("a" * (200 - quotes)), whole)
        self.assertIn("cut for display", report._display_literal("a" * (201 - quotes)))


class ScanSkipTest(unittest.TestCase):
    # scan: "(line N)" dropped from a syntax error, and the line of a whole
    # skipped file moved from 0.
    def test_a_file_that_is_not_python_is_skipped_whole_with_the_line_of_its_error(self):
        with tempfile.TemporaryDirectory() as root:
            Path(root, "broken.py").write_text("import re\n\ndef f(:\n")
            Path(root, "unary.py").write_text("x = " + "-" * 200_000 + "1\n")
            found = scan(root)
        skipped = {Path(item.file).name: item for item in found.skipped}
        self.assertIn("(line 3)", skipped["broken.py"].reason)
        self.assertEqual({item.line for item in skipped.values()}, {0})



class FixHelpersTest(unittest.TestCase):
    # firstchars.FirstSets._branch: "nullable or alternative_nullable" -> "and".
    def test_an_alternation_with_an_empty_alternative_can_match_empty(self):
        for pattern, nullable in (("(?:a|)", True), ("(?:a|b)", False)):
            with self.subTest(pattern=pattern):
                tree = parse_tree(pattern, 0)
                self.assertEqual(FirstSets(tree).sequence(tree.items, tree.flags)[1], nullable)

    # fix.tree.flatten_groups: "not av[1] and not av[2]" with av[1] -> av[2].
    def test_a_group_that_adds_a_flag_is_not_opened_up(self):
        self.assertEqual(flatten_groups(parse_tree("(?i:a)b", 0).items)[0][0], C.SUBPATTERN)
        self.assertEqual(flatten_groups(parse_tree("(?:a)b", 0).items)[0][0], C.LITERAL)
        # and one that only removes a flag (its av[2]).
        self.assertEqual(flatten_groups(parse_tree("(?-i:a)b", re.I).items)[0][0], C.SUBPATTERN)

    # fix.tree.alternatives_of: the same test, for alternatives inside a group.
    def test_alternatives_are_not_read_through_a_group_that_adds_a_flag(self):
        self.assertEqual(len(alternatives_of(parse_tree("(?:ab|cd)", 0).items)), 2)
        self.assertEqual(len(alternatives_of(parse_tree("(?i:ab|cd)", 0).items)), 1)

    # fix.verify._static_label: the exponential test negated, the finite label
    # replaced by None.
    def test_each_kind_of_pump_has_its_label_and_degree(self):
        def label(kind, degree=None):
            return _static_label(Pump(kind, degree, "", "a", "!", "test"))
        self.assertEqual(label(EXPONENTIAL), (EXPONENTIAL, math.inf))
        self.assertEqual(label(FINITE), ("finite (one fixed input, set by the pattern's size)", 0))
        self.assertEqual(label(POLYNOMIAL, 3), ("polynomial, degree 3", 3))

    # fix.verify._visible: "with_groups or run.regs is None" -> "and", and the
    # None test for each answer of finditer negated.
    def test_what_a_caller_sees_with_and_without_groups(self):
        one = MatchRun(0.0, ((0, 2), (1, 2)))
        each = MatchRun(0.0, (((0, 2), (1, 2)), None))
        self.assertEqual(_visible(one, True, "search"), ((0, 2), (1, 2)))
        self.assertEqual(_visible(one, False, "search"), (0, 2))
        self.assertIsNone(_visible(MatchRun(0.0, None), False, "search"))
        self.assertEqual(_visible(each, False, "finditer"), ((0, 2), None))


class MostDangerousModeTest(unittest.TestCase):
    # api._danger: "steepest.kind == EXPONENTIAL" negated.
    def test_an_exponential_finding_outranks_a_polynomial_one_of_the_same_verdict(self):
        def result(kind, degree):
            return Result("p", 0, "search", Verdict.CAN_HANG,
                          pumps=(Pump(kind, degree, "", "a", "!", "test"),))
        self.assertGreater(api._danger(result(EXPONENTIAL, None)), api._danger(result(POLYNOMIAL, 5)))

    # api._danger: "steepest.degree or 0" -> "and", or -> "or 1".
    def test_a_higher_degree_outranks_a_lower_and_a_linear_pump_outranks_a_fixed_input(self):
        def result(kind, degree):
            return Result("p", 0, "search", Verdict.CAN_HANG,
                          pumps=(Pump(kind, degree, "", "a", "!", "test"),))
        self.assertGreater(api._danger(result(POLYNOMIAL, 3)), api._danger(result(POLYNOMIAL, 2)))
        self.assertGreater(api._danger(result(POLYNOMIAL, 1)), api._danger(result(FINITE, None)))


class SampleTest(unittest.TestCase):
    # generate.SMALL_ATTACK_PUMPS = 8 moved by one.
    def test_the_attack_is_sampled_at_zero_to_seven_pumps(self):
        strings = sample(r"^(a+)+$", 0, 30, seed=0, pumps=(Pump(EXPONENTIAL, None, "", "a", "!", "t"),))
        self.assertIn("a" * 7 + "!", strings)
        self.assertNotIn("a" * 8 + "!", strings)


class GrowthTextTest(unittest.TestCase):
    # prove.describe_growth: "< 2" timed lengths -> "< 1", and the 1 ms in its text.
    def test_one_timed_run_is_too_few_to_fit_and_says_why(self):
        text = describe_growth(POLYNOMIAL, [(1_000, 0.0001), (2_000, 0.5)], 1)
        self.assertEqual(text, "too fast to fit (fewer than 2 runs over 1 ms)")


class CompiledUseNoteTest(unittest.TestCase):
    # scan: the uses of a compiled pattern sorted by (line, method); the key's
    # method replaced by the line again leaves same-line uses in set order.
    def test_uses_on_one_line_are_named_in_alphabetical_order(self):
        # Seven methods, so that a set's own order is almost never alphabetical.
        methods = ("sub", "search", "match", "split", "fullmatch", "finditer", "findall")
        uses = ", ".join(f"P.{method}(s)" for method in methods)
        with tempfile.TemporaryDirectory() as root:
            Path(root, "app.py").write_text(f"import re\nP = re.compile('a')\nx = {uses}\n")
            note = scan(root).sites[0].note
        expected = ", ".join(f".{method} (line 3)" for method in sorted(methods))
        self.assertTrue(note.startswith("used as " + expected), note)


class SweepReadingTest(unittest.TestCase):
    """How the measured sweep reads one attack's screening (sweep._Screened)."""

    ATTACK = Attack("", "a", "!")

    # _Screened.projected: "max(1.0, log2(ratio))" -> "max(0.0, ...)".
    def test_growth_under_linear_is_projected_as_linear(self):
        screened = _Screened(self.ATTACK, ((1_000, 0.002), (2_000, 0.003)))
        self.assertAlmostEqual(screened.projected(), 0.003 * MAX_CHARS / 2_000)

    # _Screened.steepness: "ratios[-1]" -> "ratios[-2]".
    def test_steepness_reads_the_last_doubling(self):
        screened = _Screened(self.ATTACK, ((1_000, 0.001), (2_000, 0.002), (4_000, 0.016)))
        self.assertEqual(screened.steepness()[1], -8.0)

    # _extended: "not (run.crashed or run.error)" -> "and": a run on which re
    # raised measures nothing and stays off the curve.
    def test_a_run_that_raised_or_died_is_left_off_the_curve(self):
        def run_batch(texts):
            return [MatchRun(0.5, None, error="SystemError"), MatchRun(0.0, None, crashed=True),
                    MatchRun(0.01, None, cpu_seconds=0.01)]
        screened = _extended(_Screened(self.ATTACK), run_batch, (64, 128, 256))
        self.assertEqual([cost for _, cost in screened.curve], [0.01])

    # _pump_of: the length read from the last run, not the first.
    def test_heavy_only_after_a_long_input_is_not_read_as_exponential(self):
        screened = _Screened(self.ATTACK, ((64, 0.0001), (EXPONENTIAL_CHARS + 44, 0.1)), heavy=True)
        self.assertEqual(_pump_of(screened).kind, POLYNOMIAL)

    # _pump_of: "curve[-1][0] <= EXPONENTIAL_CHARS" -> "<".
    def test_heavy_at_exactly_the_exponential_length_reads_as_exponential(self):
        screened = _Screened(self.ATTACK, ((EXPONENTIAL_CHARS, 0.1),), heavy=True)
        self.assertEqual(_pump_of(screened).kind, EXPONENTIAL)


@unittest.skipIf(os.environ.get(MUTATION_COPY_ENV), "the table names lines as written; "
                 "a mutation run's copy holds them rewritten by ast.unparse")
class EquivalentMutantTableTest(unittest.TestCase):
    """bench/mutation.py's EQUIVALENT table excuses survivors from the score;
    an entry that matches no real mutant has gone stale with its line."""

    def test_every_entry_matches_a_mutant_of_its_line_in_its_function(self):
        from bench import mutation
        for key in mutation.EQUIVALENT:
            path = key[0]
            matched = [m for m in mutation.mutants_of(mutation.ROOT / path)
                       if mutation._equivalence(m) == mutation.EQUIVALENT[key]
                       and (m.path, m.change) == (path, key[3])]
            with self.subTest(key=key):
                self.assertTrue(matched)


if __name__ == "__main__":
    unittest.main()
