"""The quick tier: the core behaviour of every test module in well under a minute.

    python3 -m unittest tests.quick              # the quick tier
    python3 -m unittest discover -s tests        # the full suite, THE test command

The full suite proves real hangs by timing CPython's re, waits out the
tool's own deadlines and loads the machine on purpose, which takes minutes.
The quick tier is every test of the full suite except those in SLOW, so it
can run on every edit; it is also what bench/mutation.py runs against each
mutant. tests/test_quick_tier.py checks that every SLOW entry still names a
test and that every test module keeps tests in the quick tier.
"""
from __future__ import annotations

import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
ROOT = TESTS_DIR.parent

# Every test that took 1 s or more in a full run (python3 -m unittest discover
# -s tests --durations 0, 2026-12-20, macOS 12 on 4 shared cores at a load of
# about 8, so roughly twice the time on an idle machine), and those added
# since that took over 2 s in the quick tier there, by test id or, where the
# class's own set-up is the slow part, by class. A new test that takes a
# second or more belongs here.
SLOW = frozenset((
    "test_bench.GrowTest.test_exponential_regex_hangs_on_a_short_attack",  # 5.3 s
    "test_cli.CommandLineUsageTest.test_wrong_calls",  # 4.3 s
    "test_cli.CommandLineVerdictTest.test_a_nested_quantifier_hang_is_measured",  # 1.0 s
    "test_cli.CommandLineVerdictTest.test_the_cloudflare_demo_reproduces_the_2019_hang",  # 13 s
    "test_cli.CommandLineVerdictTest.test_the_cloudflare_demo_text_fits_one_screen",  # 13 s
    "test_data.DevSetSchemaTest.test_compiles_field_matches_this_pythons_re",  # 1.4 s
    "test_data.PublicNumbersTest.test_safe_ids_appear_nowhere_in_the_public_results",  # 2.4 s
    "test_diff.DiffCommandTest.test_the_diff_applies_and_the_site_is_then_safe_or_its_residual_is_reported",  # 7.6 s
    "test_engine.AttackShapeAndWorkLimitTest.test_counting_repeat_gets_an_attack_that_really_fails",  # 1.9 s
    "test_engine.AttackShapeAndWorkLimitTest.test_lazy_counting_repeat_is_flagged_within_the_work_limit",  # 1.4 s
    "test_engine.AttackShapeAndWorkLimitTest.test_long_literal_is_safe_at_once_in_every_mode",  # 4.9 s
    "test_engine.AttackShapeAndWorkLimitTest.test_lookbehind_before_overlapping_alternatives_is_exponential",  # 2.7 s
    "test_engine.AttackShapeAndWorkLimitTest.test_lookbehind_class_before_word_loop_is_exponential",  # 1.1 s
    "test_engine.AttackShapeAndWorkLimitTest.test_positive_lookbehind_before_nested_plus_is_exponential",  # 2.4 s
    "test_engine.AttackShapeAndWorkLimitTest.test_three_hundred_stars_are_polynomial_within_the_work_limit",  # 5.9 s
    "test_engine.AttackShapeAndWorkLimitTest.test_twelve_dot_star_groups_are_flagged_within_the_work_limit",  # 3.8 s
    "test_engine.AttackShapeAndWorkLimitTest.test_wheel_filename_regex_is_analysed_within_the_work_limit",  # 12 s
    "test_engine.BenchRegressionTest.test_cpython_doctest_exception_re_is_flagged_with_an_attack_that_hangs",  # 1.4 s
    "test_engine.BenchRegressionTest.test_django_plural_forms_re_is_flagged_with_an_attack_that_hangs",  # 3.0 s
    "test_engine.BenchRegressionTest.test_django_truncator_words_cve_2024_27351_is_flagged_with_an_attack_that_hangs",  # 2.0 s
    "test_engine.BenchRegressionTest.test_ip_address_zone_string_cve_2026_111997_is_flagged_with_an_attack_that_hangs",  # 1.2 s
    "test_engine.BenchRegressionTest.test_markdown_footnote_block_re_is_flagged_with_an_attack_that_hangs",  # 2.3 s
    "test_engine.BenchRegressionTest.test_octokit_request_error_is_flagged_with_an_attack_that_hangs",  # 1.2 s
    "test_engine.BenchRegressionTest.test_pacote_add_git_sha_cve_2026_9496_is_flagged_with_an_attack_that_hangs",  # 1.1 s
    "test_engine.BenchRegressionTest.test_path_parse_posix_cve_2021_23343_is_flagged_with_an_attack_that_hangs",  # 2.3 s
    "test_engine.BenchRegressionTest.test_path_parse_win32_cve_2021_23343_is_flagged_with_an_attack_that_hangs",  # 3.9 s
    "test_engine.BenchRegressionTest.test_requests_get_encodings_xml_re_is_flagged_with_an_attack_that_hangs",  # 3.2 s
    "test_engine.BenchRegressionTest.test_shescape_unix_curly_braces_cve_2022_25918_is_flagged_with_an_attack_that_hangs",  # 2.7 s
    "test_engine.BenchRegressionTest.test_sshpk_sshkey_re_cve_2018_3737_is_flagged_with_an_attack_that_hangs",  # 3.1 s
    "test_engine.BenchRegressionTest.test_ssri_cve_2021_27290_is_flagged_with_an_attack_that_hangs",  # 11 s
    "test_engine.BenchRegressionTest.test_uap_core_smartwatch_cve_2020_5243_fixed_is_flagged_with_an_attack_that_hangs",  # 3.3 s
    "test_engine.BranchPriorityAndReachTest.test_a_cubic_body_inside_an_optional_atomic_prefix_is_found",  # 1.2 s
    "test_engine.BranchPriorityAndReachTest.test_a_later_branch_that_matches_does_not_stop_an_earlier_ones_backtracking",  # 4.2 s
    "test_engine.BranchPriorityAndReachTest.test_an_alternative_that_matches_the_readable_letter_does_not_hide_the_pump",  # 5.2 s
    "test_engine.BranchPriorityAndReachTest.test_an_atomic_loop_that_reads_the_run_costs_a_degree_under_search",  # 4.0 s
    "test_engine.BudgetTest.test_ten_thousand_char_chain_of_stars_finishes_or_says_budget",  # 5.3 s
    "test_engine.BudgetTest.test_wide_alternation_finishes_in_time",  # 2.7 s
    "test_engine.CaseFoldingConditionalAndBudgetTest.test_case_variants_agree_with_sre_wherever_folding_is_special",  # 2.0 s
    "test_engine.CaseFoldingConditionalAndBudgetTest.test_deeply_nested_bounded_repeats_are_exponential_not_out_of_budget",  # 2.8 s
    "test_engine.CaseFoldingConditionalAndBudgetTest.test_many_overlapping_alternatives_are_exponential_within_the_work_limit",  # 6.3 s
    "test_engine.CoarseFallbackTest.test_counted_repeats_too_large_to_unroll_still_get_a_finding",  # 23 s
    "test_engine.CoarseFallbackTest.test_the_coarse_findings_are_proven_to_hang_in_cpython",  # 13 s
    "test_engine.DeterminismTest.test_heaviest_dev_regex_gets_the_same_result_on_a_busy_machine",  # 8.2 s
    "test_engine.ExponentialTest.test_exponential_pump_hangs_the_real_matcher",  # 3.3 s
    "test_engine.FiniteBlowupTest.test_russ_cox_pattern_is_proven_to_hang_in_cpython",  # 12 s
    "test_engine.FixedBackreferenceTest.test_the_attack_is_proven_to_hang_in_cpython",  # 2.7 s
    "test_engine.FuzzedShapesTest.test_a_chain_that_cannot_start_does_not_hide_one_that_can",  # 3.9 s
    "test_engine.FuzzedShapesTest.test_a_large_fixed_cost_at_one_start_does_not_hide_a_quadratic_scan",  # 3.5 s
    "test_engine.FuzzedShapesTest.test_a_loop_in_front_retries_nested_bounded_repeats_at_every_character",  # 35 s
    "test_engine.FuzzedShapesTest.test_a_separator_word_list_behind_a_lookbehind_guard_spans_the_separator",  # 9.9 s
    "test_engine.FuzzedShapesTest.test_nested_bounded_repeats_of_a_pair_blow_up_at_every_start",  # 17 s
    "test_engine.KeywordListTest.test_3000_keywords_between_word_boundaries_are_safe_within_a_quarter_of_the_limit",  # 1.8 s
    "test_engine.KeywordListTest.test_a_loop_of_3000_made_up_keywords_gets_a_verdict",  # 3.6 s
    "test_engine.KeywordListTest.test_overlapping_words_among_3000_still_flag",  # 2.4 s
    "test_engine.LookaheadAndCycleChoiceTest.test_a_lookahead_inside_an_atomic_loop_rescans_at_every_round",  # 2.7 s
    "test_engine.LookaheadAndCycleChoiceTest.test_a_lookahead_loop_rereads_the_run_at_every_start",  # 1.8 s
    "test_engine.LookaheadAndCycleChoiceTest.test_an_unreachable_cycle_does_not_hide_a_reachable_one",  # 34 s
    "test_engine.AnchorInLookaroundTest.test_the_multiline_comment_pattern_is_proven_to_hang",  # 2.6 s
    "test_engine.DeterministicVerdictTest.test_the_same_verdict_three_times",  # 6.9 s
    "test_engine.LookaheadAttackTest",  # 149 s for its three tests, each check repeated
    "test_engine.LookaroundEvaluationTest.test_cloudflare_rewrite_keeps_a_quadratic_that_the_guard_cannot_stop",  # 2.1 s
    "test_engine.MixedSpellingFalseSafeTest.test_each_is_proven_to_hang",  # 34 s
    "test_engine.NeverSafeUnlessAnalysedTest.test_backreferences_and_conditionals_never_end_safe",  # 15 s
    "test_engine.PerStartBlowupTest.test_nested_bounded_repeats_are_proven_to_hang_in_cpython",  # 56 s
    "test_engine.PolynomialTest.test_digits_before_a_literal_backslash_are_quadratic_and_proven",  # 2.7 s
    "test_engine.HostileProbeTest.test_a_counted_repeat_measured_linear_is_not_degree_2",  # 12 s
    "test_engine.HostileProbeTest.test_a_literal_claims_no_sweep_it_did_not_run",  # 4.1 s
    "test_engine.HostileProbeTest.test_bounded_blow_up_under_search_is_proven_on_a_longer_input",  # 24 s
    "test_engine.SearchLeadTest.test_quadratic_lead_attack_really_grows_quadratically",  # 1.2 s
    "test_engine.UnicodeTest.test_unicode_digit_class_overlaps_arabic_indic_digits",  # 3.5 s
    "test_engine.WordBoundaryChainTest.test_the_pumps_are_proven_to_hang_in_cpython",  # 20 s
    "test_fix.CallShapeTest.test_a_start_guard_is_not_a_drop_in_for_searches_from_a_later_pos",  # 1.5 s
    "test_fix.CallShapeTest.test_an_anchored_collapse_holds_for_every_call_shape",  # 7.2 s
    "test_fix.CallShapeTest.test_too_few_decided_strings_is_not_verified",  # 1.7 s
    "test_fix.FixedInputFixTest.test_a_finite_pump_gets_a_fix_tested_on_its_fixed_attack",  # 6.5 s
    "test_fix.FlagshipTest.test_cloudflare_2019",  # 9.0 s
    "test_fix.FlagshipTest.test_stack_overflow_2016",  # 1.8 s
    "test_fix.MachineIndependenceTest.test_a_busy_machine_gets_the_same_fixes",  # 34 s
    "test_fix.MachineIndependenceTest.test_the_work_limit_stops_at_the_same_point_each_time",  # 2.1 s
    "test_fix.StillHangingRewriteTest.test_a_guard_and_a_proven_atomic_group_end_the_hang_together",  # 12 s
    "test_fix.StillHangingRewriteTest.test_a_rewrite_that_still_hangs_is_only_a_labelled_partial",  # 31 s
    "test_fix.StillHangingRewriteTest.test_a_fuzzed_rewrite_with_an_unanalysed_backreference_is_not_verified",  # 70 s
    "test_fix.SuggestTest.test_a_multiline_guard_that_still_hangs_on_mixed_lines_is_a_partial",  # 11 s
    "test_fix.SuggestTest.test_a_pattern_that_blows_up_on_its_own_test_strings_is_verified_on_cut_ones",  # 17 s
    "test_fix.SuggestTest.test_a_tested_not_proven_rewrite_needs_three_times_the_evidence",  # 6.1 s
    "test_fix.SuggestTest.test_an_html_comment_scan_is_exact_but_still_a_partial",  # 13 s
    "test_fix.SuggestTest.test_an_original_too_slow_on_its_long_test_strings_is_compared_on_cut_ones",  # 11 s
    "test_fix.SuggestTest.test_alternation_hangs_get_exact_verified_fixes",  # 14 s
    "test_fix.SuggestTest.test_known_hangs_get_a_verified_fast_rewrite",  # 114 s
    "test_fix.SuggestTest.test_meaning_changing_rewrite_is_never_called_verified",  # 3.0 s
    "test_fix.SuggestTest.test_the_evidence_is_worded_once_for_every_surface",  # 15 s
    "test_fix.SweptResidualTest.test_a_slow_rewrite_is_not_called_safe",  # 1.2 s
    "test_fix.SweptResidualTest.test_the_sweep_alone_finds_it_where_the_analysis_does_not",  # 1.9 s
    "test_fix.TimeBoundTest.test_fix_search_ends_at_its_deadline_and_says_so",  # 2.7 s
    "test_fix.TimeBoundTest.test_whole_check_of_the_russ_cox_case_is_bounded",  # 13 s
    "test_fuzz_quick.FoundByFuzzingTest.test_a_branch_that_cannot_start_does_not_hide_a_quadratic_scan",  # 3.7 s
    "test_fuzz_quick.FoundByFuzzingTest.test_a_guarded_word_list_rescans_at_every_word",  # 3.6 s
    "test_fuzz_quick.FoundByFuzzingTest.test_a_later_branch_that_matches_does_not_stop_the_earlier_ones_backtracking",  # 1.9 s
    "test_fuzz_quick.FoundByFuzzingTest.test_a_lead_character_before_a_nested_bounded_pair_repeat",  # 1.3 s
    "test_fuzz_quick.FoundByFuzzingTest.test_a_lookahead_that_scans_to_the_end_costs_linear_time_at_every_start",  # 1.3 s
    "test_fuzz_quick.FoundByFuzzingTest.test_a_lookbehind_alternative_does_not_hide_an_exponential_loop",  # 2.8 s
    "test_fuzz_quick.FoundByFuzzingTest.test_a_nested_bounded_repeat_after_a_possessive_run_grows_quadratically",  # 1.3 s
    "test_fuzz_quick.FoundByFuzzingTest.test_a_positive_lookahead_with_a_loop_costs_linear_time_at_every_start",  # 1.6 s
    "test_fuzz_quick.FoundByFuzzingTest.test_a_possessive_prefix_does_not_hide_nested_loops",  # 1.3 s
    "test_fuzz_quick.FoundByFuzzingTest.test_an_atomic_repeat_body_ending_in_a_counted_digit_run_is_not_called_equivalent",  # 3.9 s
    "test_fuzz_quick.FoundByFuzzingTest.test_an_atomic_repeat_inside_a_lookahead_is_not_called_equivalent",  # 1.0 s
    "test_fuzz_quick.FoundByFuzzingTest.test_an_atomic_word_list_loop_is_not_called_equivalent",  # 1.3 s
    "test_fuzz_quick.FoundByFuzzingTest.test_an_optional_atomic_prefix_does_not_hide_a_cubic_body",  # 1.9 s
    "test_fuzz_quick.FoundByFuzzingTest.test_nested_bounded_repeats_cost_their_product_at_every_start",  # 39 s
    "test_fuzz_quick.FoundByFuzzingTest.test_nested_bounded_repeats_of_pairs_and_under_match_still_blow_up",  # 60 s
    "test_fuzz_quick.FoundByFuzzingTest.test_static_misses_the_sweep_also_calls_safe",  # 34 s
    "test_fuzz_quick.FoundByFuzzingTest.test_word_lists_of_class_words_still_rescan_at_every_word",  # 2.7 s
    "test_fuzz_quick.FuzzSliceTest",  # class: its setUpClass analyses the whole slice, 15-36 s
    "test_fuzz_quick.OracleTest.test_generic_attacks_find_a_nested_quantifier_hang",  # 3.6 s
    "test_fuzz_quick.OracleTest.test_quadratic_growth_is_measured_before_it_reaches_a_second",  # 4.1 s
    "test_mutation_gaps.EquivalentMutantTableTest",  # class: enumerates every mutant of four files, 5.5 s
    "test_prove.ChildMatcherTest.test_a_cpu_limit_times_out_at_exactly_that_cost",  # 1.4 s
    "test_prove.ProveTest.test_proves_cubic_under_match",  # 3-5 s: a cubic proof at a 0.5 s budget
    "test_sweep.CheckWorstSweepsTest.test_a_hang_the_analysis_misses_in_every_mode_is_still_found",  # 10 s
    "test_sweep.HarmlessLoopTest.test_loops_whose_every_attack_matches_and_stays_linear_are_safe",  # 20 s
    "test_sweep.LinearButSlowTest.test_a_large_fixed_cost_at_every_start_is_a_degree_one_pump",  # 1.3 s
    "test_sweep.SafeControlsTest.test_linear_patterns_stay_safe_and_the_sweep_is_quick",  # 1.9 s
    "test_sweep.SweepFindsWhatIsMissedTest.test_check_reports_each_as_a_proven_hang",  # 31 s
    "test_sweep.SweepFindsWhatIsMissedTest.test_the_sweep_alone_proves_each",  # 11 s
    "test_web.DemoServerTest.test_a_fix_search_past_the_limit_keeps_the_measured_verdict",  # 6.1 s
    "test_web.DemoServerTest.test_a_measurement_past_its_limit_answers_with_the_static_verdict_marked_unfinished",  # 2.7 s
    "test_web.DemoServerTest.test_a_safe_pattern_is_answered_with_a_full_result",  # 1.0 s
    "test_web.DemoServerTest.test_flags_reach_the_check",  # 6.0 s
    "test_web.DemoServerTest.test_only_the_check_counts_against_the_rate_limit_not_its_fix_follow_up",  # 12 s
    "test_web.DemoServerTest.test_the_fix_request_reuses_the_measured_verdict",  # 17 s
    "test_web.DemoServerTest.test_with_nothing_remembered_the_fix_request_proves_as_before",  # 17 s
    "test_web.DemoServerTest.test_without_the_fix_search_no_fix_is_returned",  # 3.9 s
  # 18 s
))


def quick_tests(loader: unittest.TestLoader | None = None) -> list[unittest.TestCase]:
    """Every test of the full suite that SLOW does not name, in suite order."""
    loader = loader or unittest.TestLoader()
    everything = loader.discover(str(TESTS_DIR), top_level_dir=str(ROOT))
    return [test for test in _flatten(everything) if not is_slow(short_id(test))]


def short_id(test: unittest.TestCase) -> str:
    """A test's id as the full suite reports it, without the package name:
    test_fix.SuggestTest.test_x, as in SLOW."""
    return test.id().removeprefix("tests.")


def is_slow(test_id: str) -> bool:
    """Whether SLOW names this test, or its class."""
    return test_id in SLOW or test_id.rpartition(".")[0] in SLOW


def _flatten(suite):
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from _flatten(item)
        else:
            yield item


def load_tests(loader, standard_tests, pattern):
    """What python3 -m unittest tests.quick runs."""
    return unittest.TestSuite(quick_tests(loader))
