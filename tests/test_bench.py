"""Unit tests for the bench's own logic: the pieces whose mistakes would silently skew numbers.

Only standard-library parts are imported here, so the suite runs from a clean checkout without
the baselines (regexploit, recheck) installed.
"""
import json
import re
import unittest

from bench import datasets, fragments, measure, method_sections, readme_demos, readme_numbers, redact, spot_check, stats
from bench.baselines import recheck_tool, safe_regex
from bench.verdict import ABSTAIN, CLEAR, FLAGGED


class AttackTest(unittest.TestCase):
    def test_single_pump(self):
        self.assertEqual(measure.Attack.single("x", "ab", "!").text(3), "xababab!")

    def test_recheck_style_pumps_add_their_bias(self):
        attack = measure.Attack((("p", "a", 1), ("q", "b", -1)), "!")
        self.assertEqual(attack.text(2), "paaaqb!")

    def test_negative_counts_are_empty_not_an_error(self):
        self.assertEqual(measure.Attack((("", "a", -5),), "!").text(1), "!")


class PumpCountsTest(unittest.TestCase):
    def test_doubles_then_ends_on_the_largest_count_under_the_cap(self):
        counts = list(measure.pump_counts(measure.Attack.single("ab", "c", "!"), cap=50))
        self.assertEqual(counts, [1, 2, 4, 8, 16, 32, 47])
        self.assertEqual(len(measure.Attack.single("ab", "c", "!").text(47)), 50)

    def test_attack_longer_than_the_cap_is_not_run(self):
        self.assertEqual(list(measure.pump_counts(measure.Attack.single("x" * 60, "c", ""), cap=50)), [])

    def test_attack_without_a_pump_runs_once(self):
        self.assertEqual(list(measure.pump_counts(measure.Attack((), "fixed"), cap=50)), [1])


class GrowTest(unittest.TestCase):
    """Real child processes, small budgets: the harness must tell a hang from a linear run."""

    def test_exponential_regex_hangs_on_a_short_attack(self):
        witness = measure.grow(r"^(a+)+$", 0, "match", measure.Attack.single("", "a", "!"),
                               hang_seconds=0.05, cap=200, kill_seconds=5)
        self.assertTrue(witness.hangs)
        self.assertLess(witness.length, 200)

    def test_linear_regex_does_not_hang_up_to_the_cap(self):
        witness = measure.grow(r"^a+$", 0, "match", measure.Attack.single("", "a", "!"),
                               hang_seconds=0.5, cap=5_000)
        self.assertFalse(witness.hangs)
        self.assertEqual(witness.length, 5_000)

    def test_a_pattern_the_child_cannot_compile_is_an_error_not_a_timing(self):
        with self.assertRaises(measure.MeasureError):
            measure.time_call("(", 0, "search", "x")


class ConfusionTest(unittest.TestCase):
    def test_counts_and_rates(self):
        statuses = [FLAGGED, FLAGGED, CLEAR, CLEAR, ABSTAIN, ABSTAIN]
        truths = [True, False, True, False, True, False]
        c = stats.confusion(statuses, truths)
        self.assertEqual((c.tp, c.fp, c.fn, c.tn), (1, 1, 1, 1))
        self.assertEqual((c.abstain_positive, c.abstain_negative), (1, 1))
        self.assertAlmostEqual(c.recall, 1 / 3)   # an abstention on a positive is a miss
        self.assertAlmostEqual(c.precision, 1 / 2)

    def test_rates_are_none_when_undefined(self):
        c = stats.confusion([CLEAR], [False])
        self.assertIsNone(c.recall)
        self.assertIsNone(c.precision)

    def test_lengths_must_match(self):
        with self.assertRaises(ValueError):
            stats.confusion([FLAGGED], [True, False])


class BootstrapTest(unittest.TestCase):
    def test_identical_tools_differ_by_exactly_zero(self):
        result = stats.paired_bootstrap([True, False, True], [True, False, True], resamples=200)
        self.assertEqual((result["difference"], result["low"], result["high"]), (0.0, 0.0, 0.0))

    def test_tool_that_finds_everything_beats_one_that_finds_nothing(self):
        result = stats.paired_bootstrap([True] * 5, [False] * 5, resamples=200)
        self.assertEqual((result["difference"], result["low"], result["high"]), (1.0, 1.0, 1.0))

    def test_interval_brackets_the_estimate_and_repeats_with_the_seed(self):
        ours = [True, True, False, True, False, True, True, False]
        theirs = [False, True, False, False, False, True, False, False]
        first = stats.paired_bootstrap(ours, theirs, resamples=2_000)
        self.assertLessEqual(first["low"], first["difference"])
        self.assertLessEqual(first["difference"], first["high"])
        self.assertEqual(first, stats.paired_bootstrap(ours, theirs, resamples=2_000))

    def test_unpaired_samples_are_refused(self):
        with self.assertRaises(ValueError):
            stats.paired_bootstrap([True], [True, False])


class PercentileTest(unittest.TestCase):
    def test_nearest_rank(self):
        values = list(range(1, 101))
        self.assertEqual(stats.percentile(values, 0.95), 95)
        self.assertEqual(stats.percentile([7], 0.95), 7)
        self.assertIsNone(stats.percentile([], 0.5))


class SafeRegexRuleTest(unittest.TestCase):
    """The published heuristic: star height above 1, or more than 25 repetitions."""

    def verdict(self, pattern):
        return safe_regex.analyse(pattern, 0).status

    def test_nested_quantifier_is_flagged(self):
        self.assertEqual(self.verdict(r"(a+)+"), FLAGGED)

    def test_optional_counts_as_repetition(self):
        self.assertEqual(self.verdict(r"(a?)*"), FLAGGED)

    def test_quantifiers_side_by_side_are_not_nested(self):
        self.assertEqual(self.verdict(r"a+b*c?"), CLEAR)

    def test_more_than_25_repetitions_is_flagged(self):
        self.assertEqual(self.verdict("a?" * 25), CLEAR)
        self.assertEqual(self.verdict("a?" * 26), FLAGGED)

    def test_repetition_inside_lookahead_is_counted(self):
        self.assertEqual(self.verdict(r"(?:(?=a+)b)*"), FLAGGED)

    def test_invalid_pattern_abstains(self):
        self.assertEqual(self.verdict("("), ABSTAIN)


class RecheckFormTest(unittest.TestCase):
    def row(self, pattern, flags="", mode="search", lang="python"):
        return {"pattern": pattern, "flags": flags, "mode": mode, "lang": lang}

    def test_python_only_spellings_are_rewritten(self):
        self.assertEqual(recheck_tool.rewrite_python_only(r"\A(?P<x>a)(?P=x)\Z"), r"^(?<x>a)\k<x>$")

    def test_escaped_text_is_left_alone(self):
        self.assertEqual(recheck_tool.rewrite_python_only(r"\(?P<\\A"), r"\(?P<\\A")

    def test_call_mode_becomes_sticky_and_anchored(self):
        self.assertEqual(recheck_tool.js_form(self.row("a+", "i", "match")), ("a+", "iy"))
        self.assertEqual(recheck_tool.js_form(self.row("a+", "", "fullmatch")), ("^(?:a+)$", "y"))

    def test_js_rows_use_their_original_source(self):
        row = {**self.row("(?P<n>a)", lang="js"), "pattern_original": "(?<n>a)"}
        self.assertEqual(recheck_tool.js_form(row), ("(?<n>a)", ""))

    def test_verbose_whitespace_and_comments_are_stripped_for_js(self):
        self.assertEqual(recheck_tool.js_form(self.row("a +  # one or more\n b", "xi")), ("a+b", "i"))

    def test_strip_verbose_keeps_classes_and_escapes(self):
        self.assertEqual(recheck_tool.strip_verbose("[ #] \\  [] x] [^]#]"), "[ #]\\ [] x][^]#]")

    def test_stripped_verbose_pattern_means_the_same_to_python(self):
        verbose = r"""
            (?P<int> \d+ )      # integer part
            (?: \. \d* )?       # optional fraction
            [ ]? [#]            # literal space and hash
        """
        plain = recheck_tool.strip_verbose(verbose)
        for text in ("12.5 #", "7#", "x"):
            self.assertEqual(bool(re.fullmatch(verbose, text, re.VERBOSE)), bool(re.fullmatch(plain, text)))

    def test_runner_line_with_escaped_line_separators_parses(self):
        line = '{"id":"dev/x","status":"vulnerable","attack":{"string":"a\\u2028\\ud800b"}}'
        self.assertEqual(recheck_tool.parse_line(line)["attack"]["string"], "a\u2028\ud800b")

    def test_damaged_runner_line_is_a_tool_error_for_its_row(self):
        result = recheck_tool.parse_line('{"id":"dev/x","status":"vulnerable","attack":{"string":"a')
        self.assertEqual((result["id"], result["status"]), ("dev/x", "unknown"))
        self.assertEqual(recheck_tool.verdict(result).status, ABSTAIN)

    def test_attack_selfcheck_rebuilds_recheck_string(self):
        raw = {"attack": {"pumps": [{"prefix": "x", "pump": "ab", "bias": 1}], "suffix": "!",
                          "base": 2, "string": "xababab!"}}
        self.assertTrue(recheck_tool.attack_matches_string(raw))


class RedactTest(unittest.TestCase):
    def full(self):
        hanging_safe = {"id": "p", "key": "dev/p", "dataset": "dev", "label": "safe",
                        "measured": {"hangs": True}, "tools": {"x": {"witness": {"length": 9}}}}
        quiet_safe = {"id": "q", "key": "dev/q", "dataset": "dev", "label": "safe",
                      "measured": {"hangs": False}}
        vulnerable = {"id": "v", "key": "dev/v", "dataset": "dev", "label": "vulnerable",
                      "measured": {"hangs": True}}
        summary = {"measured_hang": {"total": 2, "advisory_safe_ids": ["p"]},
                   "tools": {"x": {"clear_but_measured_hang": ["p", "v"]}}}
        return {"datasets": {"dev": summary}, "selfcheck": ["dev/p"],
                "regexes": [hanging_safe, quiet_safe, vulnerable]}

    def test_every_safe_row_is_withheld_but_counted(self):
        public = redact.public_numbers(self.full())
        self.assertEqual([r["id"] for r in public["regexes"]], ["v"])
        self.assertEqual(public["redacted"]["rows"], 2)
        self.assertEqual(public["redacted"]["hanging_by_label_source"], {"dev": 1})
        self.assertEqual(public["datasets"]["dev"]["measured_hang"]["total"], 2)

    def test_its_id_is_removed_from_every_list(self):
        public = redact.public_numbers(self.full())
        text = json.dumps(public)
        self.assertNotIn('"p"', text)
        self.assertNotIn('"dev/p"', text)
        tool = public["datasets"]["dev"]["tools"]["x"]
        self.assertEqual(tool["clear_but_measured_hang"], ["v"])
        self.assertEqual(tool["clear_but_measured_hang_withheld"], 1)


class ReadmeNumbersTest(unittest.TestCase):
    """README.md and docs/RESULTS.md (once it exists) against the committed results."""

    def setUp(self):
        self.documents = readme_numbers.read_documents()

    def test_every_documented_number_matches_the_committed_results(self):
        self.assertEqual(readme_numbers.check_documents(self.documents), [])

    def test_submission_note_agrees_with_the_results_and_the_readme(self):
        submission = readme_numbers.SUBMISSION.read_text(encoding="utf-8")
        self.assertEqual(readme_numbers.check_submission(self.documents, submission), [])

    def test_write_restores_a_stale_number_and_a_stale_demo_block(self):
        demo = readme_demos.CLOUDFLARE.read_text(encoding="utf-8")
        seconds = readme_demos.demo_facts()["cf_seconds"]
        stale = {path: text.replace(f"({seconds} s in this run", "(9.99 s in this run")
                 .replace(demo, demo.replace(f"{seconds} s", "9.99 s"), 1)
                 for path, text in self.documents.items()}
        self.assertNotEqual(stale, self.documents)
        self.assertTrue(readme_numbers.check_documents(stale))
        written, _ = readme_numbers.write_documents(stale)
        self.assertEqual(readme_numbers.check_documents(written),
                         readme_numbers.check_documents(self.documents))

    def test_method_sections_and_numbers_match_the_committed_results(self):
        method = readme_numbers.METHOD.read_text(encoding="utf-8")
        self.assertEqual(readme_numbers.check_method(method), [])

    def test_write_regenerates_a_stale_method_section(self):
        method = readme_numbers.METHOD.read_text(encoding="utf-8")
        scan = method_sections.scan_known()
        stale = method.replace(scan, scan.replace("| advisory rows |", "| advisory rows | 999 |"), 1)
        self.assertIn("bench/METHOD.md section scan-known", readme_numbers.check_method(stale))
        written, left = readme_numbers.write_method(stale)
        self.assertEqual(left, [])
        self.assertEqual(readme_numbers.check_method(written), [])

    def test_a_number_counts_in_whichever_document_holds_its_sentence(self):
        readme = readme_numbers.README.read_text(encoding="utf-8")
        facts = readme_numbers.readme_facts()
        fragment = readme_numbers.README_FRAGMENTS[0].format(**facts)
        moved = {"README.md": readme.replace(fragment, ""), "RESULTS.md": fragment}
        self.assertNotIn(fragment, readme_numbers.check_documents(moved))
        stale = {"README.md": readme.replace(fragment, "")}
        self.assertIn(fragment, readme_numbers.check_documents(stale))


class FragmentsTest(unittest.TestCase):
    def test_numbers_are_rewritten_and_the_sentence_end_is_kept(self):
        template = "proved {proven} of {total} hangs; CI {diff_ci}."
        document = "Intro. It proved 18 of 40 hangs; CI 0.1 to 0.2. End."
        written, unwritten = fragments.rewrite([template], {"proven": 19, "total": 41,
                                                            "diff_ci": "0.15 to 0.3"}, document)
        self.assertEqual(written, "Intro. It proved 19 of 41 hangs; CI 0.15 to 0.3. End.")
        self.assertEqual(unwritten, [])

    def test_changed_wording_or_an_unsupported_claim_is_left_for_a_person(self):
        document = "it proved 18 of 40"
        _, unwritten = fragments.rewrite(["proved all {n} hangs"], {"n": 3}, document)
        self.assertEqual(unwritten, ["proved all 3 hangs"])
        _, unwritten = fragments.rewrite(["proved {n} of 40"], {"n": fragments.NOT_SO}, document)
        self.assertEqual(len(unwritten), 1)

    def test_table_rows_are_matched_cell_by_cell(self):
        written, _ = fragments.rewrite(["| x | {a_row} |"], {"a_row": "0.9 | 1 | 2"}, "| x | 0.1 | 3 | 4 |\n")
        self.assertEqual(written, "| x | 0.9 | 1 | 2 |\n")


class SpotCheckTest(unittest.TestCase):
    """The stdlib-only reproduction: which rows it touches and how it reads a difference."""

    @classmethod
    def setUpClass(cls):
        cls.rows = spot_check.stored_rows()

    def test_only_published_vulnerable_rows_are_ever_rerun(self):
        self.assertTrue(self.rows)
        self.assertEqual({row["label"] for row in self.rows}, {"vulnerable"})

    def test_the_sample_is_seeded_and_held_out_rows_are_added_on_request(self):
        first = spot_check.select(self.rows, 20, 7, with_heldout=False)
        self.assertEqual([r["id"] for r in first],
                         [r["id"] for r in spot_check.select(self.rows, 20, 7, with_heldout=False)])
        self.assertEqual({r["dataset"] for r in first}, {"dev"})
        with_heldout = spot_check.select(self.rows, 20, 7, with_heldout=True)
        self.assertEqual(len(with_heldout) - 20, sum(r["dataset"] == "heldout" for r in self.rows))

    def result(self, static_match, proof_match, borderline):
        return {"static_match": static_match, "proof_match": proof_match, "borderline": borderline}

    def test_a_proof_flip_on_a_borderline_row_is_noise_and_nothing_else_is(self):
        results = [self.result(True, False, True), self.result(True, False, False),
                   self.result(False, True, True), self.result(True, True, False)]
        totals = spot_check.summary(results)
        self.assertEqual(totals["mismatches_within_noise"], 1)
        self.assertEqual(totals["real_mismatches"], 2)


class HeldOutFlagsTest(unittest.TestCase):
    def test_python_flag_spellings(self):
        self.assertEqual(datasets.flags_from_note("flags re.IGNORECASE | re.DOTALL")[0], "is")
        self.assertEqual(datasets.flags_from_note("used with re.I | re.M.")[0], "im")
        self.assertEqual(datasets.flags_from_note("flags re.UNICODE")[0], "")

    def test_other_engines_flags_in_prose(self):
        note = "Ruby literal /^x.*/m (Ruby ^ is per-line; Ruby /m = Python DOTALL)."
        self.assertEqual(datasets.flags_from_note(note)[0], "ms")

    def test_bytes_patterns_are_reported_not_guessed(self):
        letters, unexpressed = datasets.flags_from_note("bytes pattern, flags re.A")
        self.assertEqual(letters, "a")
        self.assertEqual(unexpressed, ["bytes pattern"])

    def test_flag_bits(self):
        self.assertEqual(datasets.flag_bits("ix"), re.IGNORECASE | re.VERBOSE)


if __name__ == "__main__":
    unittest.main()
