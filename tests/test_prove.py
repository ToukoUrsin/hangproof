"""Tests for hangproof.prove: child-process timing, the growth schedule, the
proof itself on real hanging patterns, and the growth fit on synthetic curves.

Budgets are 0.05-0.2 s so the whole file stays fast; the patterns still need
real backtracking to get there, so every proof here is a measured one.
"""
import math
import re
import time
import unittest

from hangproof.model import FINITE, Pump
from hangproof.prove import (FIXED_INPUT, OVERSHOOT_FACTOR, ChildMatcher, MatchRun, Run, _bisect,
                             _within,
                             choose_proof_run, describe_growth, exponential_ratio,
                             polynomial_degree, prove, pump_counts)

# CPython 3.12.3's re raises SystemError ("The span of capturing group is
# wrong") on this valid pattern and string; found by the differential fuzzer.
SYSTEM_ERROR_PATTERN = r"(?>(a{1,3}){2,}|\sa){1,3}+"
SYSTEM_ERROR_TEXT = "aaaa\na\x0baba\n\u2160 a\x0bb\t\x0b\ra\u0663"


def _re_raises(pattern, text):
    """Whether the running Python's re raises (rather than answers) on re.match."""
    try:
        re.match(pattern, text)
    except SystemError:
        return True
    return False


# 2**47 backtracking steps: hours of work for re, so it can only end by a kill.
RUNAWAY_PATTERN = r"^(a+)+$"
RUNAWAY_TEXT = "a" * 48 + "!"


def exponential(prefix="", pump="a", suffix="!"):
    return Pump("exponential", None, prefix, pump, suffix, "test")


def polynomial(degree, prefix="", pump="a", suffix="!"):
    return Pump("polynomial", degree, prefix, pump, suffix, "test")


def fitted_number(growth):
    """The number in "x2.0 per +1 chars" or "~n^3.0"."""
    return float(re.search(r"(?:x|\^)([\d.]+)", growth).group(1))


class ChildMatcherTest(unittest.TestCase):
    def test_reports_span_and_group_spans_like_match_regs(self):
        with ChildMatcher() as child:
            runs = child.run(r"(a)(b)?", 0, "search", ["xab", "xa", "zzz"], 5.0)
        self.assertEqual(runs[0].regs, ((1, 3), (1, 2), (2, 3)))
        self.assertEqual(runs[1].regs, ((1, 2), (1, 2), (-1, -1)))
        self.assertIsNone(runs[2].regs)
        self.assertFalse(any(run.timed_out for run in runs))

    def test_runs_each_mode_as_the_matching_re_call(self):
        with ChildMatcher() as child:
            outcomes = [child.time("b", 0, mode, "ab", 5.0).regs for mode in ("search", "match", "fullmatch")]
        self.assertEqual(outcomes, [((1, 2),), None, None])

    def test_kills_a_runaway_match_at_the_timeout(self):
        with ChildMatcher() as child:
            started = time.monotonic()
            run = child.time(RUNAWAY_PATTERN, 0, "fullmatch", RUNAWAY_TEXT, 0.3)
            elapsed = time.monotonic() - started
            after = child.time("a", 0, "search", "a", 5.0)
        self.assertTrue(run.timed_out)
        self.assertEqual(run.seconds, 0.3)
        self.assertLess(elapsed, 3.0)
        self.assertEqual(after.regs, ((0, 1),), "a fresh child serves the next call")

    def test_texts_after_a_killed_one_still_get_answers(self):
        texts = ["a", RUNAWAY_TEXT, "aa"]
        with ChildMatcher() as child:
            runs = child.run(RUNAWAY_PATTERN, 0, "fullmatch", texts, 0.3)
        self.assertEqual([run.timed_out for run in runs], [False, True, False])
        self.assertEqual(runs[2].regs, ((0, 2), (0, 2)))

    def test_text_with_any_characters_round_trips(self):
        text = "\x00\n\u2028\U0001f600\ud800\"\\"
        with ChildMatcher() as child:
            run = child.time(r"(?s).+", 0, "fullmatch", text, 5.0)
        self.assertEqual(run.regs, ((0, len(text)),))

    def test_a_batch_stops_at_its_deadline(self):
        texts = ["a", RUNAWAY_TEXT, RUNAWAY_TEXT, RUNAWAY_TEXT]
        with ChildMatcher() as child:
            started = time.monotonic()
            runs = child.run(RUNAWAY_PATTERN, 0, "fullmatch", texts, 5.0,
                             deadline=started + 0.5)
            elapsed = time.monotonic() - started
        self.assertLess(elapsed, 2.0)
        self.assertEqual(runs[0].regs, ((0, 1), (0, 1)))
        self.assertLess(len(runs), len(texts), "texts past the deadline are not run")

    def test_a_batch_whose_deadline_has_passed_runs_nothing(self):
        with ChildMatcher() as child:
            runs = child.run("a", 0, "search", ["a", "b"], 1.0, deadline=time.monotonic() - 1.0)
        self.assertEqual(runs, [])

    def test_a_child_that_dies_gives_an_unmeasured_run_not_an_error(self):
        # "(" makes the child's re.compile raise, so its process exits mid-request.
        with ChildMatcher() as child:
            runs = child.run("(", 0, "search", ["a"], 2.0)
            after = child.time("a", 0, "search", "a", 2.0)
        self.assertTrue(runs[0].crashed)
        self.assertTrue(runs[0].timed_out, "no answer")
        self.assertEqual(after.regs, ((0, 1),), "a fresh child serves the next call")

    def test_an_error_raised_by_re_itself_is_an_answer_not_a_crash(self):
        if not _re_raises(SYSTEM_ERROR_PATTERN, SYSTEM_ERROR_TEXT):
            self.skipTest("this Python's re answers that call without raising")
        with ChildMatcher() as child:
            runs = child.run(SYSTEM_ERROR_PATTERN, 0, "match", [SYSTEM_ERROR_TEXT, "aa"], 5.0)
        self.assertIn("re raised SystemError", runs[0].error)
        self.assertFalse(runs[0].answered)
        self.assertTrue(runs[1].answered, "the same child carries on")

    def test_a_cpu_limit_times_out_at_exactly_that_cost(self):
        # The wall-clock limit is far away; the call's own CPU time stops it.
        with ChildMatcher() as child:
            started = time.monotonic()
            run = child.run(RUNAWAY_PATTERN, 0, "fullmatch", [RUNAWAY_TEXT], 30.0, cpu_limit_s=0.2)[0]
            elapsed = time.monotonic() - started
            after = child.time("a", 0, "search", "a", 5.0)
        self.assertTrue(run.timed_out)
        self.assertEqual(run.cost, 0.2)
        self.assertLess(elapsed, 5.0)
        self.assertEqual(after.regs, ((0, 1),))

    def test_a_crash_under_a_cpu_limit_is_still_a_crash(self):
        with ChildMatcher() as child:
            run = child.run("(", 0, "search", ["a"], 5.0, cpu_limit_s=0.5)[0]
        self.assertTrue(run.crashed)

    def test_a_finished_call_over_its_cpu_limit_is_timed_out_at_the_limit(self):
        # Where no kernel timer stops a call (Windows), the parent marks it.
        over = MatchRun(0.3, ((0, 1),), cpu_seconds=0.3)
        self.assertEqual((_within(over, 0.1).timed_out, _within(over, 0.1).cost), (True, 0.1))
        self.assertIs(_within(over, None), over)
        self.assertIs(_within(over, 0.5), over)

    def test_stop_at_timeout_leaves_the_rest_unrun(self):
        with ChildMatcher() as child:
            runs = child.run(RUNAWAY_PATTERN, 0, "fullmatch", ["a", RUNAWAY_TEXT, "aa"], 0.3,
                             stop_at_timeout=True)
        self.assertEqual([run.timed_out for run in runs], [False, True])

    def test_each_call_reports_its_cpu_time_too(self):
        with ChildMatcher() as child:
            run = child.time("a+", 0, "search", "a" * 1000, 5.0)
        self.assertIsNotNone(run.cpu_seconds)
        self.assertEqual(run.cost, run.cpu_seconds)

    def test_rejects_an_unknown_method(self):
        with ChildMatcher() as child, self.assertRaises(ValueError):
            child.run("a", 0, "findall", ["a"], 1.0)


class PumpCountsTest(unittest.TestCase):
    def test_exponential_steps_by_one_then_by_an_eighth(self):
        self.assertEqual(list(pump_counts("exponential", 30)), list(range(1, 31)))
        counts = list(pump_counts("exponential", 100))
        self.assertEqual(counts[:64], list(range(1, 65)))
        self.assertEqual(counts[64:], [72, 81, 91, 100])

    def test_polynomial_doubles_and_ends_at_the_cap(self):
        self.assertEqual(list(pump_counts("polynomial", 100)), [1, 2, 4, 8, 16, 32, 64, 100])

    def test_nothing_fits(self):
        self.assertEqual(list(pump_counts("polynomial", 0)), [])
        self.assertEqual(list(pump_counts("exponential", -5)), [])

    def test_cap_of_one(self):
        self.assertEqual(list(pump_counts("exponential", 1)), [1])


class ProveTest(unittest.TestCase):
    def test_proves_exponential_with_a_measured_run_over_budget(self):
        proof = prove(r"^(a+)+$", 0, "fullmatch", exponential(), budget_s=0.1)
        self.assertTrue(proof.proven)
        self.assertFalse(proof.stopped, "a completed run proves it")
        self.assertEqual(proof.call, "re.fullmatch")
        chars, seconds = proof.curve[-1]
        self.assertGreater(seconds, 0.1)
        self.assertLess(chars, 40)
        # Each extra 'a' doubles the ways to split the run between the two loops.
        self.assertTrue(proof.growth.endswith("per +1 chars"), proof.growth)
        self.assertTrue(1.5 <= fitted_number(proof.growth) <= 2.6, proof.growth)

    def test_proves_quadratic_trailing_space_under_search(self):
        proof = prove(r"\s+$", 0, "search", polynomial(2, pump=" ", suffix="x"), budget_s=0.1)
        self.assertTrue(proof.proven)
        self.assertGreater(proof.curve[-1][1], 0.1)
        self.assertTrue(1.6 <= fitted_number(proof.growth) <= 2.5, proof.growth)

    def test_proves_cubic_under_match(self):
        # A cubic needs a wide range of lengths over FIT_FLOOR_S for its fit: from
        # 20 ms to a proof run of 0.1-0.4 s its length grows only 1.7-2.7 times,
        # and on a fast CPU (E2B) the fit came out under 2.4 once. Half a second
        # of budget gives about 4 times the length; the test is in the slow tier.
        proof = prove(r"a*a*a*b", 0, "match", polynomial(3), budget_s=0.5)
        self.assertTrue(proof.proven)
        self.assertTrue(2.4 <= fitted_number(proof.growth) <= 3.6, proof.growth)

    def test_proves_cubic_under_match_quickly(self):
        proof = prove(r"a*a*a*b", 0, "match", polynomial(3), budget_s=0.1)
        self.assertTrue(proof.proven)
        self.assertGreater(proof.curve[-1][1], 0.1)

    def test_safe_pattern_is_measured_up_to_the_cap_and_not_proven(self):
        proof = prove(r"^a+$", 0, "fullmatch", polynomial(1), budget_s=0.1, cap_chars=5000)
        self.assertFalse(proof.proven)
        lengths = [chars for chars, _ in proof.curve]
        self.assertEqual(lengths[-1], 5000)
        self.assertTrue(all(chars <= 5000 for chars in lengths))
        self.assertTrue(all(seconds <= 0.1 for _, seconds in proof.curve))
        self.assertNotIn("total limit", proof.growth, "a proof that finishes in time says nothing")

    def test_cap_respected_with_a_multi_character_pump(self):
        proof = prove(r"^(?:ab)+$", 0, "fullmatch", polynomial(1, prefix="<", pump="ab", suffix=">"),
                      budget_s=0.1, cap_chars=1002)
        self.assertEqual(proof.curve[-1][0], 1002)

    def test_cap_too_small_for_even_one_pump_runs_nothing(self):
        proof = prove(r"^(a+)+$", 0, "fullmatch", exponential(prefix="x" * 10), budget_s=0.1, cap_chars=5)
        self.assertEqual(proof.curve, ())
        self.assertFalse(proof.proven)
        self.assertFalse(proof.stopped)

    def test_runaway_is_killed_at_per_try_timeout_and_counts_as_proof(self):
        # One pump of 48 a's is already hours of backtracking.
        started = time.monotonic()
        proof = prove(RUNAWAY_PATTERN, 0, "fullmatch", exponential(pump="a" * 48), budget_s=0.05,
                      per_try_timeout_s=0.3)
        self.assertLess(time.monotonic() - started, 5.0)
        self.assertTrue(proof.proven)
        self.assertEqual(proof.curve, ((49, 0.3),))
        # Nothing completed to bisect towards, so the proof rests on the kill and says so.
        self.assertIn("stopped at the 0.3 s limit", proof.growth)
        self.assertNotIn("total limit", proof.growth, "the run's own limit killed it, not the deadline")
        self.assertTrue(proof.stopped)

    def test_a_jump_past_the_budget_is_bisected_to_a_measured_run(self):
        # Degree 6: doubling the input multiplies the time by about 64, so the
        # doubling schedule lands far past the budget or in the kill; the
        # proof must still be a completed run just over the budget.
        budget = 0.05
        proof = prove(r"a*a*a*a*a*a*b", 0, "match", polynomial(6), budget_s=budget,
                      per_try_timeout_s=0.3)
        self.assertTrue(proof.proven)
        chars, seconds = proof.curve[-1]
        self.assertGreater(seconds, budget)
        self.assertLessEqual(seconds, OVERSHOOT_FACTOR * budget)
        self.assertNotIn("stopped", proof.growth)
        self.assertFalse(proof.stopped)
        lengths = [length for length, _ in proof.curve]
        self.assertEqual(lengths, sorted(set(lengths)), "one run per length, shortest first")

    def test_the_whole_proof_stops_at_its_deadline_and_says_so(self):
        # Every single run is allowed 10 s, but the proof as a whole only 0.5 s
        # of CPU; the wall clock backs that up WALL_BACKSTOP_FACTOR times longer.
        from hangproof.budget import WALL_BACKSTOP_FACTOR
        started = time.monotonic()
        proof = prove(RUNAWAY_PATTERN, 0, "fullmatch", exponential(pump="a" * 48), budget_s=0.05,
                      per_try_timeout_s=10.0, deadline_s=0.5)
        self.assertLess(time.monotonic() - started, WALL_BACKSTOP_FACTOR * 0.5 + 2.0)
        self.assertTrue(proof.stopped, "the run cut at the deadline is only a lower bound")
        self.assertIn("0.5 s total limit", proof.growth)

    def test_rejects_arguments_that_could_not_prove_anything(self):
        pump = exponential()
        bad_calls = [
            dict(mode="findall"),
            dict(budget_s=0.0),
            dict(budget_s=math.nan),
            dict(budget_s=1.0, per_try_timeout_s=1.0),
            dict(cap_chars=0),
            dict(pump=exponential(pump="")),
            dict(pump=Pump("linear", None, "", "a", "!", "test")),
            dict(deadline_s=0.0),
        ]
        for overrides in bad_calls:
            arguments = {"pattern": "a+", "flags": 0, "mode": "search", "pump": pump, **overrides}
            with self.subTest(overrides=overrides), self.assertRaises(ValueError):
                prove(**arguments)

    def test_invalid_pattern_raises_re_error(self):
        with self.assertRaises(re.error):
            prove("(", 0, "search", exponential(), budget_s=0.1)


class FixedInputTest(unittest.TestCase):
    """A finite pump: one fixed attack, whose cost the pattern's size sets."""

    def test_a_fixed_attack_is_timed_not_grown(self):
        # Russ Cox's (a?){25}a{25}: the attack is "a" * 26 + "!", and no
        # longer input makes it worse; killed at 0.3 s, it passes 0.05 s.
        attack = Pump(FINITE, None, "a" * 26, "", "!", "test")
        proof = prove(r"(a?){25}a{25}", 0, "fullmatch", attack, budget_s=0.05, per_try_timeout_s=0.3)
        self.assertTrue(proof.proven)
        self.assertEqual(len(proof.curve), 1)
        self.assertEqual(proof.curve[0][0], 27)
        self.assertTrue(proof.growth.startswith(FIXED_INPUT), proof.growth)

    def test_a_fast_fixed_attack_proves_nothing(self):
        proof = prove(r"a+", 0, "match", Pump(FINITE, None, "aaa", "", "", "test"), budget_s=0.05)
        self.assertFalse(proof.proven)
        self.assertEqual(len(proof.curve), 1)
        self.assertFalse(proof.stopped)


class UnmeasuredRunTest(unittest.TestCase):
    def test_a_run_on_which_re_raises_proves_nothing(self):
        if not _re_raises(SYSTEM_ERROR_PATTERN, SYSTEM_ERROR_TEXT):
            self.skipTest("this Python's re answers that call without raising")
        attack = Pump(FINITE, None, SYSTEM_ERROR_TEXT, "", "", "test")
        proof = prove(SYSTEM_ERROR_PATTERN, 0, "match", attack, budget_s=0.05)
        self.assertFalse(proof.proven)
        self.assertIn("not measured", proof.growth)


class BisectTest(unittest.TestCase):
    """Where the bisection lands, on hand-made times (budget 0.1 s, so the
    proof should take between 0.1 s and 0.4 s)."""

    def test_it_climbs_from_below_to_the_first_landing(self):
        def time_at(n, timeout_s):
            return Run(n, n, 0.001 * 2 ** (n - 8))   # n=12: 0.016, 14: 0.064, 15: 0.128

        runs = [Run(8, 8, 0.001), Run(16, 16, 10.0, killed=True)]
        self.assertEqual([run.n for run in _bisect(time_at, runs, 0.1, 10.0)], [12, 14, 15])

    def test_it_steps_down_from_a_run_far_over(self):
        def time_at(n, timeout_s):
            return Run(n, n, 0.002 * 4 ** (n - 8))   # n=12: 0.512, 10: 0.032, 11: 0.128

        runs = [Run(8, 8, 0.002), Run(16, 16, 10.0, killed=True)]
        self.assertEqual([run.n for run in _bisect(time_at, runs, 0.1, 10.0)], [12, 10, 11])

    def test_it_stops_when_the_deadline_has_passed(self):
        runs = [Run(8, 8, 0.001), Run(16, 16, 10.0, killed=True)]
        self.assertEqual(_bisect(lambda n, timeout_s: None, runs, 0.1, 10.0), [])


class ChooseProofRunTest(unittest.TestCase):
    """Which run a proof rests on, on hand-made runs (budget 0.1 s)."""

    def test_a_completed_run_just_over_the_budget_wins(self):
        runs = [Run(4, 4, 0.05), Run(8, 8, 10.0, killed=True), Run(6, 6, 0.9), Run(5, 5, 0.3)]
        self.assertEqual(choose_proof_run(runs, 0.1), Run(5, 5, 0.3))

    def test_a_completed_overshoot_beats_a_kill(self):
        runs = [Run(4, 4, 0.05), Run(8, 8, 0.9), Run(9, 9, 10.0, killed=True)]
        self.assertEqual(choose_proof_run(runs, 0.1), Run(8, 8, 0.9))

    def test_a_run_at_exactly_four_times_the_budget_still_lands(self):
        runs = [Run(4, 4, 0.05), Run(5, 5, 0.4), Run(6, 6, 0.5)]
        self.assertEqual(choose_proof_run(runs, 0.1), Run(5, 5, 0.4))

    def test_a_kill_is_the_last_resort(self):
        runs = [Run(1, 49, 0.3, killed=True)]
        self.assertEqual(choose_proof_run(runs, 0.1), runs[0])

    def test_nothing_over_the_budget_proves_nothing(self):
        self.assertIsNone(choose_proof_run([Run(1, 2, 0.01), Run(2, 3, 0.02)], 0.1))


class GrowthFitTest(unittest.TestCase):
    def test_exponential_ratio_per_pump(self):
        curve = [(n, 1e-4 * 2 ** n) for n in range(1, 20)]
        self.assertEqual(describe_growth("exponential", curve, 1), "x2.0 per +1 chars")

    def test_exponential_ratio_counts_whole_pumps(self):
        # Two characters per pump, time doubling per pump.
        curve = [(chars, 1e-4 * 2 ** (chars / 2)) for chars in range(2, 40, 2)]
        self.assertAlmostEqual(exponential_ratio(curve, 2), 2.0)
        self.assertEqual(describe_growth("exponential", curve, 2), "x2.0 per +2 chars")

    def test_polynomial_degree(self):
        curve = [(2 ** k, 1e-9 * (2 ** k) ** 3) for k in range(4, 14)]
        self.assertAlmostEqual(polynomial_degree(curve), 3.0)
        self.assertEqual(describe_growth("polynomial", curve, 1), "~n^3.0")

    def test_runs_under_the_noise_floor_are_ignored(self):
        noise = [(8, 5e-4), (16, 2e-4), (32, 9e-4)]
        signal = [(2 ** k, 1e-8 * (2 ** k) ** 2) for k in range(9, 14)]
        self.assertEqual(describe_growth("polynomial", noise + signal, 1), "~n^2.0")

    def test_fit_uses_the_slowest_points(self):
        # A lower-order term dominates early; the tail shows the true degree.
        curve = [(n, 1e-6 * n + 1e-12 * n ** 3) for n in (2 ** k for k in range(4, 18))]
        self.assertTrue(2.8 <= fitted_number(describe_growth("polynomial", curve, 1)) <= 3.0)

    def test_too_fast_to_fit(self):
        curve = [(n, 1e-5) for n in range(1, 10)]
        self.assertTrue(describe_growth("exponential", curve, 1).startswith("too fast to fit"))
        self.assertTrue(describe_growth("polynomial", [], 1).startswith("too fast to fit"))

    def test_killed_run_is_named(self):
        curve = [(n, 1e-3 * 2 ** n) for n in range(1, 6)]
        self.assertEqual(describe_growth("exponential", curve, 1, stopped_at=10.0),
                         "x2.0 per +1 chars (proof run stopped at the 10 s limit: "
                         "its time is a lower bound)")


class LoadIndependenceTest(unittest.TestCase):
    """Verdicts must not change when other programs load the machine: every
    time limit that decides one counts CPU seconds, and the wall clock only
    backs it up (wall-clock limits once changed verdicts at load 8 to 55)."""

    def test_the_analysis_safety_net_counts_cpu_not_waiting(self):
        from hangproof.budget import Budget, BudgetExceeded, CLOCK_CHECK_EVERY
        idle = Budget(10**9, 0.2)
        time.sleep(0.3)   # wall time passes, no CPU is used: still within the net
        idle.spend(CLOCK_CHECK_EVERY)
        busy = Budget(10**9, 0.2)
        spin_until = time.process_time() + 0.3
        while time.process_time() < spin_until:
            pass
        with self.assertRaises(BudgetExceeded) as stop:
            busy.spend(CLOCK_CHECK_EVERY)
        self.assertEqual(stop.exception.args, ("time",))

    def test_an_allowance_counts_the_childs_cost_and_not_waiting(self):
        from hangproof.prove import CpuAllowance
        allowance = CpuAllowance(0.2)
        time.sleep(0.25)
        self.assertTrue(allowance.in_time())
        allowance.spend([MatchRun(5.0, None, cpu_seconds=0.25)])
        self.assertFalse(allowance.in_time())

    def test_a_slow_wall_clock_does_not_prove_a_hang(self):
        # Every call takes 2 s of wall time (a loaded machine) but almost no CPU:
        # the budget is about CPU, so nothing is proven and the curve is CPU time.
        from unittest import mock

        def loaded(self, pattern, flags, method, texts, timeout_s, **_):
            return [MatchRun(2.0, None, cpu_seconds=1e-6 * len(text)) for text in texts]

        with mock.patch.object(ChildMatcher, "run", loaded):
            proof = prove(r"\s+$", 0, "search", polynomial(2, pump=" "), budget_s=1.0)
        self.assertFalse(proof.proven)
        self.assertLess(max(seconds for _, seconds in proof.curve), 1.0)

    def test_a_run_stopped_by_the_wall_backstop_measures_nothing(self):
        from hangproof.prove import _starved
        self.assertTrue(_starved(MatchRun(40.0, None, timed_out=True)))
        self.assertFalse(_starved(MatchRun(1.0, None, timed_out=True, cpu_seconds=1.0)))


class FitOnSlowRunsTest(unittest.TestCase):
    """The growth of a proof is fitted on runs of at least FIT_FLOOR_S of CPU:
    on a fast CPU (E2B) the 0.1 s bar is passed at a short length, and runs
    of a few milliseconds made a quadratic read ~n^2.6."""

    @staticmethod
    def quadratic(n):
        return 0.024 * (n / 4096) ** 2

    def test_short_distorted_runs_do_not_bend_the_fit(self):
        from hangproof.prove import _proof
        # the short runs are off (per-call costs, timer resolution); the long ones are n^2
        runs = [Run(1024, 1024, 0.0005), Run(2048, 2048, 0.003)]
        runs += [Run(n, n, self.quadratic(n)) for n in (4096, 5793, 8192)]
        proof = _proof("search", polynomial(2, pump=" "), runs, 0.09)
        self.assertTrue(proof.proven)
        self.assertEqual(proof.growth, "~n^2.0")

    def test_runs_are_added_between_lengths_until_three_pass_the_floor(self):
        from hangproof.prove import FIT_FLOOR_S, FIT_MIN_POINTS, _fill_for_fit
        runs = [Run(n, n, self.quadratic(n)) for n in (1024, 2048, 4096, 8192)]
        asked = []

        def time_at(n, timeout_s):
            asked.append(n)
            return Run(n, n, self.quadratic(n))

        extra = _fill_for_fit(time_at, runs, 0.09, 10.0)
        self.assertTrue(all(4096 < n < 8192 or 2048 < n < 4096 for n in asked), asked)
        strong = {run.n for run in runs + extra if run.seconds >= FIT_FLOOR_S}
        self.assertGreaterEqual(len(strong), FIT_MIN_POINTS)

    def test_a_cubic_is_fitted_on_its_slow_runs(self):
        from hangproof.prove import _proof
        runs = [Run(64, 64, 0.0003), Run(128, 128, 0.0009)]   # short runs, off
        runs += [Run(n, n, 0.02 * (n / 256) ** 3) for n in (256, 362, 512)]
        proof = _proof("match", polynomial(3), runs, 0.1)
        self.assertEqual(proof.growth, "~n^3.0")

    def test_consecutive_pump_counts_leave_nothing_to_fill(self):
        from hangproof.prove import _fill_for_fit
        # an exponential pump grows one pump at a time: 22 and 23 pass the floor,
        # 23 is the proof run, and there is no count between them to try
        runs = [Run(n, n, 0.01 * 2 ** (n - 20)) for n in range(18, 24)]
        self.assertEqual(_fill_for_fit(lambda n, t: self.fail("no run expected"), runs, 0.05, 10.0),
                         [])


class CallsFromALaterPositionTest(unittest.TestCase):
    """The child makes re.search, re.match and re.fullmatch calls from later
    positions (pattern.search(s, pos) and the like), as the fix verifier needs
    for uses the scan cannot trace."""

    def test_match_and_fullmatch_from_later_positions_answer_as_re_does(self):
        from hangproof.prove import CALLS
        cases = (("ab", "search_from", "xxab"), ("ab", "match_from", "xab"),
                 ("b", "fullmatch_from", "ab"), (r"(?<=x)a", "match_from", "xaxa"))
        with ChildMatcher() as child:
            for pattern, method, text in cases:
                with self.subTest(method=method, pattern=pattern):
                    self.assertIn(method, CALLS)
                    call = getattr(re.compile(pattern), method[:-len("_from")])
                    positions = [pos for pos in (1, 2, len(text) // 2) if 0 < pos <= len(text)]
                    expected = tuple(found.regs if found else None
                                     for found in (call(text, pos) for pos in positions))
                    run = child.run(pattern, 0, method, [text], 10.0)[0]
                    self.assertEqual(run.regs, expected)


if __name__ == "__main__":
    unittest.main()
