"""Tests for hangproof.sweep, the measured safety net behind a SAFE verdict.

The analysis can miss a pump; the sweep's generic attacks must then find and
prove it, while patterns that really are linear stay SAFE and cost little.
"""
import re
import time
import unittest

from hangproof import api, sweep
from hangproof.api import check, check_worst
from hangproof.model import EXPONENTIAL, POLYNOMIAL, Verdict
from hangproof.prove import MatchRun
from hangproof.model import Proof
from hangproof.sweep import Attack, grew_superlinearly, _next_stage, _pump_of, _Screened, attacks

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


class HarmlessLoopTest(unittest.TestCase):
    """An ambiguous loop that no input makes fail after it, and that stays
    linear in the engine, is SAFE (judge round 6)."""

    def test_loops_whose_every_attack_matches_and_stays_linear_are_safe(self):
        for pattern, mode in ((r"^(\s|.)*$", "search"), (r"\A(?:\w+\W*){2,}\Z", "search")):
            with self.subTest(pattern=pattern):
                result = check(pattern, 0, mode, budget_s=BUDGET_S)
                self.assertEqual(result.verdict, Verdict.SAFE, result.notes)
                self.assertIsNone(result.fix)
                self.assertTrue(any(note.startswith(api.NO_FAILING_ENDING) for note in result.notes))

    def test_a_harmless_loop_beside_a_backreference_is_not_called_safe(self):
        # The same measurement, but \1 was never analysed: never SAFE (README)
        result = check(r"(a*)*\1", 0, "search", budget_s=BUDGET_S)
        self.assertEqual(result.verdict, Verdict.UNSUPPORTED, result.notes)
        self.assertTrue(any(note.startswith(api.NO_FAILING_ENDING) for note in result.notes))

    def test_a_loop_whose_attack_fails_keeps_its_verdict(self):
        # ^(a+)+$ fails on "a" * n + "!": a real exponential hang.
        result = check(r"^(a+)+$", 0, "fullmatch", fix=False, budget_s=BUDGET_S)
        self.assertEqual(result.verdict, Verdict.HANGS_PROVEN)

    def test_a_curve_short_of_the_cap_or_growing_is_not_linear_enough(self):
        def proof(curve, proven=False):
            return Proof("re.search", tuple(curve), proven, "")
        self.assertTrue(api._stays_linear(proof([(25_000, 0.001), (50_000, 0.002),
                                                 (100_000, 0.004)])))
        self.assertTrue(api._stays_linear(proof([(50_000, 0.00002), (99_999, 0.00006)])))
        self.assertFalse(api._stays_linear(proof([(25_000, 0.001), (50_000, 0.004)])), "short")
        self.assertFalse(api._stays_linear(proof([(50_000, 0.01), (100_000, 0.04)])), "quadratic")
        self.assertFalse(api._stays_linear(proof([(50_000, 0.0001), (100_000, 0.004)])),
                         "nothing timed to compare with")


class SafeControlsTest(unittest.TestCase):
    def test_linear_patterns_stay_safe_and_the_sweep_is_quick(self):
        for pattern, mode in SAFE_CONTROLS:
            with self.subTest(pattern=pattern):
                started = time.monotonic()
                found = sweep.sweep(pattern, 0, mode)
                self.assertLess(time.monotonic() - started, 3.0)
                self.assertIsNone(found.pump)
                result = check(pattern, 0, mode, fix=False)
                self.assertEqual(result.verdict, Verdict.SAFE)
                self.assertIn(f"a measured sweep of {found.attacks} attacks found no growth",
                              " ".join(result.notes))


class GrowthReadingTest(unittest.TestCase):
    """How a screened attack is read, on hand-made curves."""

    def screened(self, costs, heavy=False):
        curve = tuple((64 * 2 ** index, cost) for index, cost in enumerate(costs))
        return _Screened(Attack("", "a", "!"), curve, heavy)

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

    def test_the_last_step_to_the_cap_is_scaled_to_one_doubling(self):
        quadratic = ((65_536, 0.04), (100_000, 0.04 * (100_000 / 65_536) ** 2))
        (ratio,) = _Screened(Attack("", "a", "!"), quadratic).ratios
        self.assertAlmostEqual(ratio, 4.0)

    def test_a_lead_goes_in_front_of_the_pump(self):
        pump = _pump_of(_Screened(Attack("b", "a", ""), ((64, 0.1),), heavy=True))
        self.assertEqual((pump.prefix, pump.pump, pump.suffix), ("b", "a", ""))
        self.assertIn("'b' + 'a' * n", pump.where)


class AttackShapesTest(unittest.TestCase):
    """The shapes the fuzzer's misses needed, besides runs of one character."""

    def test_words_are_joined_by_each_separator_class_the_pattern_names(self):
        # Fuzz case 1890 hung on "a-" * 10,000, a separator the old shapes lacked.
        units = {attack.unit for attack in attacks(r"(?:\w+-)*\w+\.", 0)}
        for separator in "-.":
            self.assertTrue(any(len(unit) == 2 and unit[0].isalnum() and unit[1] == separator
                                for unit in units), separator)

    def test_separators_the_pattern_does_not_tell_apart_count_once(self):
        units = {attack.unit for attack in attacks(r"\w+[ ,]+", 0)}
        joined = {unit[1] for unit in units if len(unit) == 2 and unit[0].isalnum()}
        self.assertEqual(len(joined & set(" ,")), 1, joined)

    def test_a_lead_character_comes_before_a_run_of_another(self):
        # Fuzz cases 2758 ("a" + " " * 19,999) and 3084 ("b" + "a" * 19,999).
        led = {(attack.lead, attack.unit) for attack in attacks(r"b{1,3}a+c", 0) if attack.lead}
        self.assertIn(("b", "a"), led)

    def test_a_lead_a_match_can_start_with_comes_before_a_run_of_pairs(self):
        # Fuzz case 4494 (DOTALL, match) hung on "c" + "ab" * 9,999.
        shapes = {(attack.lead, attack.unit) for attack in attacks(r"c((?:ab){1,5}){1,6}!", re.S)}
        self.assertIn(("c", "ab"), shapes)
        self.assertEqual({lead for lead, _ in shapes if lead}, {"c"}, "only c can start a match")

    def test_texts_reach_the_readme_cap(self):
        self.assertEqual(sweep.LENGTHS[-1], 100_000)
        self.assertEqual(len(Attack("b", "a", "!").text(100_000)), 100_001)


class ProofGrowthTest(unittest.TestCase):
    """A proof under the budget still shows super-linear growth the screening cut off."""

    def proof(self, curve):
        return Proof("re.search", tuple(curve), False, "~n^2")

    def test_x3_over_the_last_doubling_is_superlinear(self):
        # Fuzz case 356: 0.110 s at 50,000 characters, 0.413 s at 100,000.
        self.assertTrue(grew_superlinearly(self.proof([(25_000, 0.04), (50_000, 0.110),
                                                        (100_000, 0.413)])))
        self.assertFalse(grew_superlinearly(self.proof([(50_000, 0.110), (100_000, 0.230)])))

    def test_close_bisection_runs_are_not_read_as_growth(self):
        curve = [(50_000, 0.110), (90_000, 0.200), (100_000, 0.260)]
        self.assertFalse(grew_superlinearly(self.proof(curve)))


class _CountingBatch:
    """Stands in for a child's batch: every run costs cost_at(len(text)); records the lengths."""

    def __init__(self, cost_at):
        self.cost_at, self.lengths = cost_at, []

    def __call__(self, texts):
        self.lengths += [len(text) for text in texts]
        return [MatchRun(self.cost_at(len(text)), None) for text in texts]


class StagingTest(unittest.TestCase):
    """Longer texts are timed only while a curve is not clearly cheap."""

    def test_an_unmeasurably_fast_curve_is_projected_at_the_assumed_degree(self):
        screened = _Screened(Attack("", "a", ""), ((2_048, 0.00002),))
        self.assertAlmostEqual(screened.projected(), 0.00002 * (100_000 / 2_048) ** 2)

    def test_a_clearly_cheap_curve_goes_no_further(self):
        batch = _CountingBatch(lambda chars: chars * 1e-8)
        cheap = _Screened(Attack("", "a", ""), ((1_024, 1e-5), (2_048, 2e-5)))
        self.assertEqual(_next_stage([cheap], batch, sweep.STAGES[1], 1.0, lambda: True), [cheap])
        self.assertEqual(batch.lengths, [])

    def test_past_50k_only_when_the_curve_projects_past_half_the_budget(self):
        # Linear: 0.3 s at 100,000 characters, past half of a 0.25 s budget only.
        batch = _CountingBatch(lambda chars: chars * 3e-6)
        curve = tuple((chars, chars * 3e-6) for chars in (16_384, 32_768))
        linear = _Screened(Attack("", "a", ""), curve)
        _next_stage([linear], batch, sweep.STAGES[2], 1.0, lambda: True)
        self.assertEqual(batch.lengths, [])
        (longer,) = _next_stage([linear], batch, sweep.STAGES[2], 0.25, lambda: True)
        self.assertEqual(batch.lengths, [65_536, 100_000])
        self.assertEqual(longer.curve[-1][0], 100_000)


if __name__ == "__main__":
    unittest.main()
