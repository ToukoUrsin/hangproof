"""Behaviour that mutation testing (bench/mutation.py) showed no other test pinned.

Each test here kills a mutant that survived the quick tier: the comment above
it names the line and the change. They are the edges a reader would check by
hand (a boundary value, an error path), written down once.
"""
import unittest
from contextlib import ExitStack

from hangproof import api, prove
from hangproof.budget import Budget
from hangproof.fix import NOT_MEASURED, _Choice, suggest
from hangproof.fix.rules import alternation_rewrite, combined_rewrite
from hangproof.fix.verify import Residual
from hangproof.fix.writer import write_pattern
from hangproof.model import EXPONENTIAL, Fix, Proof, Pump
from hangproof.sre_tree import parse_tree
from hangproof.syntax import in_category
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
                             ("\u0663", False)):
            with self.subTest(ch=ch):
                self.assertEqual(in_category("digit", ch, ascii_only=True), expected)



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


class RewriteRuleEdgeTest(unittest.TestCase):
    # fix.rules.combined_rewrite: "len(applied) < 2" -> "<= 2".
    def test_two_exact_rules_in_turn_make_a_combined_rewrite(self):
        tree = parse_tree(r"(a+)+b", 0)
        rewrite = combined_rewrite(tree, "match")
        self.assertEqual(write_pattern(rewrite.items, tree), "(a++)b")
        self.assertEqual([step.rule for step in rewrite.steps], ["nested repeat", "possessive"])

    # fix.rules.alternation: "strings is None or len(strings) < 2 or not all(strings)",
    # "or" -> "and". An empty alternative ends re's loop, which the rule's
    # proof does not cover, so the alternation is left alone.
    def test_an_alternation_with_an_empty_alternative_is_left_alone(self):
        self.assertIsNotNone(alternation_rewrite(parse_tree(r"(?:a|aa)+b", 0)))
        self.assertIsNone(alternation_rewrite(parse_tree(r"(?:a|aa|)+b", 0)))


if __name__ == "__main__":
    unittest.main()
