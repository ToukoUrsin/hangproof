"""Behaviour that mutation testing (bench/mutation.py) showed no other test pinned.

Each test here kills a mutant that survived the quick tier: the comment above
it names the line and the change. They are the edges a reader would check by
hand (a boundary value, an error path), written down once.
"""
import unittest
from contextlib import ExitStack

from hangproof import api, prove
from hangproof.model import Proof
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


if __name__ == "__main__":
    unittest.main()
