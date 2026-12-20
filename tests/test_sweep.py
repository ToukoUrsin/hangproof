"""Tests for hangproof.sweep, the measured safety net behind a SAFE verdict.

The analysis can miss a pump; the sweep's generic attacks must then find and
prove it, while patterns that really are linear stay SAFE and cost little.
"""
import re
import time
import unittest

from hangproof import sweep
from hangproof.api import check, check_worst
from hangproof.model import EXPONENTIAL, POLYNOMIAL, Verdict
from hangproof.sweep import _pump_of, _Screened

# Patterns of the kind judges found called SAFE: a word loop that must end in
# a character it cannot reach (quadratic under search), and nested small
# bounded repeats whose fixed but large cost is paid at every start.
MISSED = [
    (r"\b(\w+\s+)*\w+\.", "search"),
    (r"\b(\w+ +)*\w+\.", "search"),
    (r"\b(\w+\s+)+\w+!", "search"),
    (r"\b(\d+\s+)*\d+\.", "search"),
    (r"\b(\w+,\s*)*\w+;", "search"),
    (r"(a{1,5}){1,5}b", "search"),
]
SAFE_CONTROLS = [(r"^[a-z]+$", "search"), (r"\d{4}-\d{2}", "search"), (r"^(?:foo|bar)+$", "fullmatch")]
BUDGET_S = 0.2


class SweepFindsWhatIsMissedTest(unittest.TestCase):
    def test_the_sweep_alone_proves_each(self):
        for pattern, mode in MISSED:
            with self.subTest(pattern=pattern):
                found = sweep.sweep(pattern, 0, mode, budget_s=BUDGET_S)
                self.assertIsNotNone(found.pump, f"{found.attacks} attacks")
                self.assertTrue(found.proof.proven, found.proof)
                self.assertEqual(found.note, sweep.FOUND_BY_SWEEP)
                if found.pump.kind == POLYNOMIAL:
                    # The pump's degree agrees with the growth its proof measured.
                    measured = float(re.search(r"~n\^([\d.]+)", found.proof.growth).group(1))
                    self.assertEqual(found.pump.degree, max(1, round(measured)), found.proof.growth)

    def test_check_reports_each_as_a_proven_hang(self):
        # Whether the analysis or the sweep finds it, check() must not say SAFE.
        for pattern, mode in MISSED:
            with self.subTest(pattern=pattern):
                result = check(pattern, 0, mode, fix=False, budget_s=BUDGET_S)
                self.assertEqual(result.verdict, Verdict.HANGS_PROVEN, result.notes)


class LinearButSlowTest(unittest.TestCase):
    def test_a_large_fixed_cost_at_every_start_is_a_degree_one_pump(self):
        # (a{1,5}){1,5}b pays the same bounded but large cost at every start
        # of re.search: proven slow, yet its time grows only linearly.
        found = sweep.sweep(r"(a{1,5}){1,5}b", 0, "search", budget_s=BUDGET_S)
        self.assertEqual((found.pump.kind, found.pump.degree), (POLYNOMIAL, 1))
        self.assertTrue(found.proof.proven)


class CheckWorstSweepsTest(unittest.TestCase):
    """check_worst sweeps every mode when all of them are SAFE on paper."""

    def test_a_hang_the_analysis_misses_in_every_mode_is_still_found(self):
        result = check_worst(r"(a{1,5}){1,5}b", 0, ("fullmatch", "match", "search"), fix=False,
                             budget_s=BUDGET_S)
        # Whether the analysis (the engine now names this case) or the sweep finds it.
        self.assertEqual(result.verdict, Verdict.HANGS_PROVEN)
        self.assertEqual(result.mode, "search")

    def test_a_linear_pattern_stays_safe_within_the_shared_budget(self):
        started = time.monotonic()
        result = check_worst(r"^[a-z]+$", 0, ("search", "match", "fullmatch"), fix=False)
        self.assertLess(time.monotonic() - started, sweep.SHARED_SWEEP_DEADLINE_S + 1.0)
        self.assertEqual(result.verdict, Verdict.SAFE)
        self.assertTrue(any(note.startswith("a measured sweep of") for note in result.notes))


class SafeControlsTest(unittest.TestCase):
    def test_linear_patterns_stay_safe_and_the_sweep_is_quick(self):
        for pattern, mode in SAFE_CONTROLS:
            with self.subTest(pattern=pattern):
                started = time.monotonic()
                found = sweep.sweep(pattern, 0, mode)
                self.assertLess(time.monotonic() - started, 2.5)
                self.assertIsNone(found.pump)
                result = check(pattern, 0, mode, fix=False)
                self.assertEqual(result.verdict, Verdict.SAFE)
                self.assertIn(f"a measured sweep of {found.attacks} attacks found no growth",
                              " ".join(result.notes))


class GrowthReadingTest(unittest.TestCase):
    """How a screened attack is read, on hand-made curves."""

    def screened(self, costs, heavy=False):
        curve = tuple((64 * 2 ** index, cost) for index, cost in enumerate(costs))
        return _Screened("a", "!", curve, heavy)

    def test_x3_per_doubling_twice_in_a_row_is_superlinear(self):
        self.assertTrue(self.screened([0.001, 0.004, 0.016]).superlinear)
        self.assertFalse(self.screened([0.001, 0.004, 0.008]).superlinear)
        self.assertFalse(self.screened([0.0001, 0.0004, 0.0016]).superlinear, "under the noise floor")

    def test_a_heavy_attack_that_grew_linearly_is_a_degree_one_pump(self):
        pump = _pump_of(self.screened([0.025, 0.05, 0.1], heavy=True))
        self.assertEqual((pump.kind, pump.degree), (POLYNOMIAL, 1))

    def test_steep_or_instantly_heavy_growth_is_exponential(self):
        self.assertEqual(_pump_of(self.screened([0.001, 0.03])).kind, EXPONENTIAL)
        self.assertEqual(_pump_of(self.screened([0.1], heavy=True)).kind, EXPONENTIAL)

    def test_a_quadratic_attack_is_degree_two(self):
        pump = _pump_of(self.screened([0.001, 0.004, 0.016]))
        self.assertEqual((pump.kind, pump.degree), (POLYNOMIAL, 2))


if __name__ == "__main__":
    unittest.main()
