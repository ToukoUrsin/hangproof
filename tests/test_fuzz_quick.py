"""A seeded slice of the differential fuzzer (bench/fuzz.py), and every broken
promise it has found.

The full fuzz runs thousands of generated regexes in parallel and writes
bench/fuzz.json; this slice keeps its core promises in the normal suite:
no generated pattern crashes the analysis or breaks a static rule, the same
pattern gets the same Result under another hash seed, and a fix called
verified still agrees with the original on strings its own verifier never
saw. The oracles themselves are tested first, on cases with a known answer,
so that a silent slice means the promises hold, not that the checks are dead.
FoundByFuzzingTest, last, runs the default check (with its measured sweep
and proof) on each pattern the fuzz broke, which takes most of the time.
"""
import json
import os
import re
import subprocess
import sys
import unittest
from dataclasses import replace
from pathlib import Path
from unittest import mock

from bench.fuzz import (Case, Finding, Matcher, _rechecked_alone, attack_generically, compare, compiles,
                        fix_findings, fresh_sample, generate_cases, has_unanalysed_construct,
                        hash_seed_fingerprint, plain, static_findings, superlinear_growth)
from hangproof.api import check
from hangproof.fix import suggest
from hangproof.model import Verdict

ROOT = Path(__file__).resolve().parent.parent
SEED = 20261219
# Each analysed pattern costs the slice about 0.15 s (two analyses, and a
# third under another hash seed for the first HASH_SEED_SLICE); generating
# one costs nothing, so the construct check reads a larger set.
SLICE = 60
HASH_SEED_SLICE = 15
GENERATED = 150
# The fixer's own search dominates this slice's time, so it gets few cases and
# a small sample: enough strings to leave the 2,000 decided ones the fixer
# needs before it calls a rewrite verified (hangproof.fix.verify.MIN_DECIDED),
# with room for strings the original is too slow on. The fresh sample is a
# tenth of the full fuzz's.
FIX_ATTEMPTS = 3
FIXER_SAMPLES = 3_000
QUICK_SAMPLE = 5_000
# The proof budget of FoundByFuzzingTest's checks (the default is 1 s).
REGRESSION_BUDGET_S = 0.25


class OracleTest(unittest.TestCase):
    """Each oracle fires on a case whose answer is known."""

    def test_the_matcher_kills_a_runaway_match_and_carries_on(self):
        with Matcher() as matcher:
            rows = matcher.run([("^(a+)+$", 0, "match")],
                               [("a" * 40 + "!", "", 0, ""), ("aa", "", 0, "")], kill_s=0.2)
        self.assertTrue(rows[0][0].killed)
        self.assertEqual(rows[1][0].regs, ((0, 2), (0, 2)))

    def test_an_exception_inside_re_is_an_answer_not_a_dead_matcher(self):
        # CPython 3.12.3's re raises SystemError on this valid pattern and text
        # (fuzz case 3374); a fixed re answers normally. Either way the matcher
        # must answer and go on to the next text.
        text = "aaaa\na\x0baba\n\u2160 a\x0bb\t\x0b\ra\u0663"
        with Matcher() as matcher:
            rows = matcher.run([(r"(?>(a{1,3}){2,}|\sa){1,3}+", 0, "match")],
                               [plain(text), plain("aa")], kill_s=1.0)
        self.assertIn(rows[0][0].error, (None, "SystemError"))
        # {2,} needs two rounds, so the group holds the second "a".
        self.assertEqual(rows[1][0].regs, ((0, 2), (1, 2)))

    def test_generic_attacks_find_a_nested_quantifier_hang(self):
        with Matcher() as matcher:
            attacked = attack_generically("^(a+)+$", 0, "match", matcher)
        self.assertIsNotNone(attacked.hang)
        self.assertIn("'!'", attacked.hang)

    def test_generic_attacks_leave_a_linear_pattern_alone(self):
        with Matcher() as matcher:
            attacked = attack_generically("a[bc]+", 0, "search", matcher)
        self.assertEqual((attacked.hang, attacked.growth), (None, None))
        self.assertGreater(attacked.attacks, 300)

    def test_quadratic_growth_is_measured_before_it_reaches_a_second(self):
        # re.search retries the lazy scan at every start: n^2/2 steps.
        growth = superlinear_growth("[a-c]*?b", 0, "search", ("", "a", 8_000, ""))
        self.assertIsNotNone(growth)
        self.assertIsNone(superlinear_growth("a[bc]+", 0, "search", ("a", "b", 20_000, "")))

    def test_comparison_finds_where_an_atomic_alternation_changes_meaning(self):
        # (?>a|ab) commits to "a", so "abc" no longer matches: the kind of
        # rewrite a fixer must never call equivalent.
        original, rewrite = "(?:a|ab)c", "(?>a|ab)c"
        texts = fresh_sample(original, rewrite, 0, (), 2_000, seed="oracle")
        with Matcher() as matcher:
            result = compare(original, rewrite, 0, "fullmatch", texts, matcher)
        self.assertGreater(result.disagreed, 0)
        self.assertEqual(result.counterexample, "abc")

    def test_a_rewrite_killed_where_the_original_answered_waits_for_a_quiet_recheck(self):
        # (?:a|a)*b gives no answer on a run of a's within COMPARE_KILL_S; a*b answers at once
        with Matcher() as matcher:
            result = compare("a*b", "(?:a|a)*b", 0, "match", ["ab", "a" * 40], matcher)
        self.assertEqual((result.disagreed, result.unanswered), (0, ("a" * 40,)))

    def test_a_rewrite_that_still_gives_no_answer_alone_disagrees(self):
        finding = Finding("false_fix_disagrees", Case(0, "a*b", 0, "match"), "under load",
                          recheck=("a*b", "(?:a|a)*b", ("a" * 40,)))
        with mock.patch("bench.fuzz.RECHECK_KILL_S", 1.0):
            kept = _rechecked_alone(finding)
        self.assertIsNotNone(kept)
        self.assertIn("rewrite no answer within 1 s, timed alone", kept.detail)
        self.assertIsNone(kept.recheck)

    def test_a_rewrite_as_slow_as_its_original_is_not_a_disagreement(self):
        # the 74204ee fuzz run: both took about 3.2 s of CPU alone, yet under
        # eight workers only the rewrite was killed at COMPARE_KILL_S
        finding = Finding("false_fix_disagrees", Case(0, r"\s*$", 0, "search"), "under load",
                          recheck=(r"\s*$", r"[ \t\n\r\f\v]*$", (" " * 6_000 + "x",)))
        self.assertIsNone(_rechecked_alone(finding))

    def test_a_rewrite_that_answers_alike_but_far_slower_disagrees(self):
        # \s*x rescans the spaces from every start: quadratic, where x alone is linear
        finding = Finding("false_fix_disagrees", Case(0, "x", 0, "search"), "under load",
                          recheck=("x", r"\s*x", (" " * 8_000,)))
        with mock.patch("bench.fuzz.COMPARE_KILL_S", 0.01):
            kept = _rechecked_alone(finding)
        self.assertIsNotNone(kept)
        self.assertIn("same answer, but the rewrite takes", kept.detail)

    def test_validity_comes_from_re_compile_itself(self):
        self.assertTrue(compiles(Case(0, "(a)", 0, "search")))
        self.assertFalse(compiles(Case(0, "(a", 0, "search")))
        # Only the compiler, not the parser, rejects a variable-width look-behind.
        self.assertFalse(compiles(Case(0, "(?<=a+)b", 0, "search")))

    def test_backreferences_and_conditionals_are_found_at_any_depth(self):
        for pattern, expected in (("(a)\\1", True), ("(?=(a)(?:b|\\1))", True),
                                  ("(a)?(?(1)b|c)", True), ("(a)(?:b|c)*", False)):
            with self.subTest(pattern=pattern):
                self.assertEqual(has_unanalysed_construct(Case(0, pattern, 0, "search")), expected)


class GeneratorTest(unittest.TestCase):
    def test_same_seed_same_cases_and_another_seed_other_cases(self):
        self.assertEqual(generate_cases(SEED, 50), generate_cases(SEED, 50))
        self.assertNotEqual(generate_cases(SEED, 50), generate_cases(SEED + 1, 50))

    def test_the_slice_uses_every_construct_the_analysis_has_a_rule_for(self):
        text = "".join(case.pattern for case in generate_cases(SEED, GENERATED))
        # The last two are the shapes reviewers found false SAFEs in: a guarded word
        # list and nested bounded repeats.
        for construct in ("(?>", "(?=", "(?!", "(?<", "*?", "++", "{", "|", "\\b", "$", "\\1", "(?(",
                          "(?<!\\w)", "}){"):
            with self.subTest(construct=construct):
                self.assertIn(construct, text)


class FuzzSliceTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        generated = generate_cases(SEED, GENERATED)
        # An invalid pattern is answered at re.compile, before any analysis, so
        # every one of the larger set joins the slice at no cost.
        invalid = [case for case in generated[SLICE:] if not compiles(case)]
        cls.cases = generated[:SLICE] + invalid
        cls.outcomes = [static_findings(case) for case in cls.cases]

    def test_no_generated_pattern_crashes_or_breaks_a_static_promise(self):
        findings = [finding for outcome in self.outcomes for finding in outcome.findings]
        self.assertFalse(findings, f"{len(findings)} broken: {findings[:1]}")

    def test_the_slice_reaches_every_verdict_a_generated_pattern_can_get(self):
        verdicts = {outcome.result.verdict for outcome in self.outcomes if outcome.result}
        self.assertLessEqual({Verdict.SAFE, Verdict.CAN_HANG, Verdict.UNSUPPORTED, Verdict.INVALID},
                             verdicts)

    def test_results_do_not_depend_on_the_hash_seed(self):
        cases = self.cases[:HASH_SEED_SLICE]
        # This process hashes str with a random seed, the child with a fixed
        # one: two different seeds, as in the full fuzz.
        here = [hash_seed_fingerprint(case) for case in cases]
        there = _fingerprints_in_child(cases, "1")
        differing = [case.pattern for case, a, b in zip(cases, here, there) if a != b]
        self.assertFalse(differing, "other Results under PYTHONHASHSEED=1")

    def test_verified_fixes_agree_with_the_original_on_a_fresh_sample(self):
        # The shortest can-hang patterns first: the fixer's search and the
        # re-check grow with the pattern, and this slice has seconds, not minutes.
        hanging = sorted(((case, outcome.result) for case, outcome in zip(self.cases, self.outcomes)
                          if outcome.result and outcome.result.verdict is Verdict.CAN_HANG),
                         key=lambda item: (len(item[0].pattern), item[0].number))
        rechecked = 0
        with Matcher() as matcher:
            for case, result in hanging[:FIX_ATTEMPTS]:
                fix = suggest(case.pattern, case.flags, case.mode, result.pumps, samples=FIXER_SAMPLES)
                if not (fix and fix.verified):
                    continue
                rechecked += 1
                with self.subTest(pattern=case.pattern, rewrite=fix.pattern):
                    stats, findings = fix_findings(case, replace(result, fix=fix), QUICK_SAMPLE, matcher)
                    self.assertFalse(findings, f"{findings[:1]}")
                    self.assertGreater(stats["compared"], QUICK_SAMPLE // 2)
        self.assertGreater(rechecked, 0, f"none of the {FIX_ATTEMPTS} shortest can-hang cases got a verified fix")


class FoundByFuzzingTest(unittest.TestCase):
    """Broken promises the full fuzz found (bench/fuzz.json), or reviewers found in
    shapes the fuzz now generates on purpose, kept as tests until the analysis
    or the fixer is corrected. Times are CPython 3.12.3 on the E2B sandbox,
    each run in a fresh interpreter by bench.measure.

    A pattern's SAFE is asserted on the default check, which measures a
    sweep of attacks before a SAFE stands: that is what hangproof promises.
    A rewrite's residual "safe" comes from the static analysis alone, so it
    is asserted on check(prove=False)."""

    def assertNotSafe(self, pattern, flags, mode):
        """The default check, sweep included, does not call pattern SAFE.

        A quarter-second budget keeps each proof short: the promise tested
        is "not SAFE" (CAN_HANG or HANGS_PROVEN), not a one-second hang.
        """
        result = check(pattern, flags, mode, fix=False, budget_s=REGRESSION_BUDGET_S)
        self.assertNotEqual(result.verdict, Verdict.SAFE, f"{pattern!r} under re.{mode}")

    def assertResidualNotSafe(self, rewrite, flags, mode):
        result = check(rewrite, flags, mode, prove=False, fix=False)
        self.assertNotEqual(result.verdict, Verdict.SAFE, f"rewrite {rewrite!r} under re.{mode}")

    def assertVerifiedFixAgreesOn(self, pattern, flags, mode, text):
        """If check() calls its rewrite verified, the rewrite answers text as the original does."""
        fix = check(pattern, flags, mode, prove=False, fix=True).fix
        if fix is not None and fix.verified:
            old = getattr(re.compile(pattern, flags), mode)(text)
            new = getattr(re.compile(fix.pattern, flags), mode)(text)
            self.assertEqual(old and old.regs, new and new.regs, f"verified rewrite {fix.pattern!r}")

    def test_a_branch_that_cannot_start_does_not_hide_a_quadratic_scan(self):
        # re.search on "c" * 20,000: 1.84 s ("c" * 10,000: 0.46 s), and
        # [a-c]*?b alone is flagged; only the extra branch [ab] makes it "safe".
        self.assertNotSafe("[ab]|[a-c]*?b", 0, "search")
        # The same shape stays under a second at 20,000 characters but grows x4
        # per doubling: 0.12 s at 10,000, 0.57 s at 20,000.
        self.assertNotSafe("b|[bc]*b", 0, "search")

    def test_a_later_branch_that_matches_does_not_stop_the_earlier_ones_backtracking(self):
        # re.match on "a" * 20,000: 2.0 s. sre tries branches in order, so the
        # quadratic first branch fails completely before "|a" matches.
        self.assertNotSafe("a(?:a+){2}b|a", 0, "match")
        self.assertNotSafe("a(?:(?!ca)|a+){2}?b|a", 0, "match")

    def test_an_optional_atomic_prefix_does_not_hide_a_cubic_body(self):
        # re.fullmatch on "0" * 2,500 runs past 4 s; the body alone is flagged
        # cubic. Fuzz case 231 as generated.
        self.assertNotSafe(r"(?>((?>c{2,}a|\B^).|a[ab](?!a|c{2}a(?<!b))|([bc]c{2,}[a-c]|c+(?<=a)b+?)?+)?"
                           r"\d(?:(\ba*|\w{2,}){1,3}c{1,3}))\b", 0, "fullmatch")

    def test_a_lookahead_that_scans_to_the_end_costs_linear_time_at_every_start(self):
        # Fuzz case 837. re.search on "a" + "b" * n: 0.091 s at 10,000 and
        # 0.363 s at 20,000 (x4.0). At every start (?=[ab]*) reads the rest
        # of the run before \A fails, so the search is quadratic.
        self.assertNotSafe(r"(?>(?=[ab]*)\Aa)?+\b", 0, "search")

    def test_a_rewrite_called_safe_is_not_quadratic(self):
        # Fuzz case 267: the fix for [ab]*(?>\s{2,})\B|(?<=a) reports the
        # residual "safe", yet re.search on "b" + "\n" * n + "a" takes 0.124 s
        # at 10,000 and 0.545 s at 20,000 (x4.4): (?>\s{2,}) reads the whole
        # newline run at every start before \B fails.
        self.assertResidualNotSafe(r"(?<![ab])[ab]*(?>\s{2,})\B|(?<=a)", 0, "search")

    def test_an_atomic_repeat_inside_a_lookahead_is_not_called_equivalent(self):
        # Fuzz case 312: the atomic group stops the lookahead's repeat from
        # giving back what b{2} needs, so on "abbbbabb" the original matches
        # (regs ((0, 2), (1, 2), (1, 6))) and the suggested rewrite does not.
        self.assertVerifiedFixAgreesOn(
            r"\b\w(a{1,3}+[bc]|(?=b$|\d[a-c]a|([bc]{2}b{1,3}+|[ab]{2}[bc][^a]\w)+b{2})[^a])",
            0, "search", "abbbbabb")

    def test_a_positive_lookahead_with_a_loop_costs_linear_time_at_every_start(self):
        # Fuzz case 2997 is (?=b+b\W|a(?<=a)) under DOTALL; reduced: re.search
        # on "b" * n takes 0.465 s at 10,000 and 1.688 s at 20,000 (x3.6):
        # b+ reads the rest of the run at every start before \W fails.
        self.assertNotSafe(r"(?=b+\W)", 0, "search")
        self.assertNotSafe(r"(?=b+b\W|a(?<=a))", re.S, "search")

    def test_a_lookbehind_alternative_does_not_hide_an_exponential_loop(self):
        # Fuzz case 4422 is ([^a]{0,2}|(?<!b)(?<=a).)*? under fullmatch;
        # reduced: (b{0,2}|(?<=a).)* runs past 3 s on "b" * 2,500 + "a", while
        # ([^a]{0,2})* alone is flagged exponential.
        self.assertNotSafe(r"(b{0,2}|(?<=a).)*", 0, "fullmatch")
        self.assertNotSafe(r"([^a]{0,2}|(?<!b)(?<=a).)*?", 0, "fullmatch")

    def test_a_possessive_prefix_does_not_hide_nested_loops(self):
        # Reduced from fuzz case 1671: re.fullmatch on "cb" * 1,250 runs past 3 s.
        self.assertNotSafe(r"(?:c{0,2}+((\B|c)(\sa)*+)+b){2,}?\d", 0, "fullmatch")

    def test_a_rewrite_whose_lookahead_scans_on_is_not_called_safe(self):
        # Fuzz case 2712: the fix's residual is "safe", yet re.match on
        # "b" + "a" * n + "b" takes 0.091 s at 10,000 and 0.386 s at 20,000
        # (x4.2): each round of (?>a(?=a[a-c]+b))+ reads to the end of the run.
        self.assertResidualNotSafe(r"b(?:(?<!b)\d{0,2}(?:\b(?:a*?|a)[ab]{1,3}c+)*|a(?>a(?=a[a-c]+b))+)",
                                   0, "match")

    def test_an_atomic_lazy_optional_is_not_called_equivalent(self):
        # Fuzz case 1105: (?:\dc??){0,2} -> (?>\dc??){0,2} commits to the
        # lazy choice; on "cb\u0663ccc" re.search gives regs ((0, 5), (-1, -1))
        # for the original and no match for the rewrite.
        self.assertVerifiedFixAgreesOn(
            r"a{0,2}(?:bc[bc]{2,}+(?<=a)|(?=(?<!b)|c\B.{2,}^|\w{2,}(?<!b)(?<!b))c)(?:b(?:([a-c]){2,}+ba"
            r"|(?:\dc??){0,2})??(?!(?>[ab]{2,}+\w??|(?<!b)a{2})+?$(?>\Wc\s)|[^a](?(1)[^a]{2}[a-c]"
            r"|\s{2}[ab])|[^a]\B[a-c]{2,}?)).", 0, "search", "cb\u0663ccc")

    def test_an_atomic_repeat_body_ending_in_a_counted_digit_run_is_not_called_equivalent(self):
        # Fuzz case 3530 (DOTALL, fullmatch): the rewrite makes each round of
        # (?:\s\d{1,3}|...){2,} atomic; on the text below the original gives
        # regs ((0, 11), (0, 5)) and the rewrite no match.
        self.assertVerifiedFixAgreesOn(
            r"((?>b[ab]*c|[a-c])a++(?>a$){2,}+|(?:(?<!b)(?:\W{1,3}c|c\Z|\bb)[a-c]c){1,3}[bc]){1,3}"
            r"(?>(?:\s\d{1,3}|(?!bcc\Z|$)c*+a?[^a]){2,}c{2,})(?!\1\w{2,}+)",
            re.S, "fullmatch", "\U0001F600cccc\x85\u0663\u0663ccc")

    def test_a_guarded_word_list_rescans_at_every_word(self):
        # Found by a reviewer. re.search on ("a" + separator) * n + "!": at every
        # word boundary the list is walked to the end before the terminator
        # fails. 0.85 s at 10,000 characters and 3.72 s at 20,000 for
        # \b(\w+\s+)*\w+\.; the other separators and the lookbehind guard
        # take 0.60-0.77 s and 2.4-3.1 s. "-" and ":" as separators behave as
        # "," does (0.60 and 0.70 s at 10,000), so the comma stands for them.
        for pattern in (r"\b(\w+\s+)*\w+\.", r"\b(\w+,)*\w+\.", r"(?<!\w)(\w+\s+)*\w+\."):
            with self.subTest(pattern=pattern):
                self.assertNotSafe(pattern, 0, "search")

    def test_nested_bounded_repeats_cost_their_product_at_every_start(self):
        # Found by a reviewer. Each start of re.search tries every split of the
        # run into rounds before the follower fails: linear in the input, but
        # with a constant that grows as the bounds multiply. (a{1,5}){1,5}b on
        # "a" * n: 0.58 s at 10,000 characters, 1.16 s at 20,000;
        # (\w{1,6}){1,6}@ already runs past 4 s at 10,000.
        self.assertNotSafe(r"(a{1,5}){1,5}b", 0, "search")
        self.assertNotSafe(r"(\w{1,6}){1,6}@", 0, "search")

    def test_word_lists_of_class_words_still_rescan_at_every_word(self):
        # Fuzz run on HEAD f82a304, static verdicts. Case 1069: re.search on
        # "a," * 10,000 ran past 2 s. Case 1114, a word list inside a
        # lookahead: re.search on "0" * 20,000 took 1.72 s.
        self.assertNotSafe(r"(?<![a-c])(?:[a-c]+-)*[a-c]+:a?|(?>bc){0,2}(?<![a-c])(?:[ab]+,)+[ab]+-",
                           0, "search")
        self.assertNotSafe(r"(?=(?:bb)(?<![a-c])(\w*\s*){1,3}\w*-\d|(?!(a+)|\d{2,}^)a{2}?[a-c])",
                           0, "search")

    def test_nested_bounded_repeats_of_pairs_and_under_match_still_blow_up(self):
        # Same run. Case 1254: re.search on "ab" * 10,000 ran past 2 s.
        # Case 1477 (MULTILINE, fullmatch) and case 1598 (match): "a" * 20,000
        # ran past 2 s.
        self.assertNotSafe(r"((?:ab){0,5}){2,6}a\A((?:ab){1,2}){2,6}c", 0, "search")
        self.assertNotSafe(r".{2,}(?:a{1,6}){2,5}!a{1,3}|(?<!b)(?:a{1,4}){1,2}c", re.M, "fullmatch")
        self.assertNotSafe(r"(?>[a-c]{2,}(.{1,5}){0,6}!(?>^(\w+ )+\w+|a|c)|^([ab]+\s+){1,3}[ab]+,a"
                           r"|(?:(?:ab){2,2}){0,4}!((?:ab){0,5}){0,5}b)c{0,2}", 0, "match")

    def test_a_nested_bounded_repeat_after_a_possessive_run_grows_quadratically(self):
        # Same run, case 2288 (DOTALL): re.search on "c" * n + "a" took
        # 0.030 s at 10,000 characters and 0.121 s at 20,000 (x4.0).
        self.assertNotSafe(r"(?:c)*+\A(\w{0,6}){1,5}a", re.S, "search")

    def test_an_atomic_word_list_loop_is_not_called_equivalent(self):
        # Same run, case 545: the rewrite makes each round of (\w*[ ,]+)*
        # atomic; on "ab  ,ccc!a.0ba" re.match gives the original regs
        # ((0, 5), (0, 4), (5, 8)) and the rewrite no match.
        self.assertVerifiedFixAgreesOn(r"(?<![a-c])(\w*[ ,]+)*\w*,(?=(\w{1,4}){1,3}!a)", 0, "match",
                                       "ab  ,ccc!a.0ba")

    def test_a_rewrite_called_safe_does_not_hang_on_pairs(self):
        # Same run, case 3274: the fix's residual is "safe", yet re.search on
        # "ab" * 10,000 runs past 2 s on the rewrite.
        self.assertResidualNotSafe(r"[a-c]bc|b{1,3}c{2,}c|(?<![ab])[ab]*((?:ab){1,6}){0,6}!", 0,
                                   "search")

    def test_static_misses_the_sweep_also_calls_safe(self):
        # Fuzz run on HEAD f82a304 (--no-fixes, 3,500 patterns): 19 static
        # SAFEs hung; the default check's sweep proved 13 of them and still
        # called these SAFE. Times are the generic attack that hung:
        # case 1890 re.search on "a-" * 10,000 past 2 s; 2362 re.fullmatch on
        # "ab" * 49,999 + "!" 1.08 s; 2699 re.search on "ab" * 49,999 + "!"
        # 1.56 s; 2758 re.search on "a" + " " * 19,999 past 2 s; 3084 (ASCII)
        # re.match on "b" + "a" * 19,999 past 2 s. Case 1069 is in
        # test_word_lists_of_class_words_still_rescan_at_every_word.
        cases = (
            (r"\b(?:(?>(?<![a-c])(?:\w+-)*\w+\.)\A)"
             r"|(\A)(?>$(?:[^a]{0,2}\b^|(\w){2}\s*|\Zb)(?>b)a|bb).{2,}+", 0, "search"),
            (r"(\W?(?:(?=ac)|\s)\Z|.+((?:ab){0,3}){1,5}b)(?:\A){2}", 0, "fullmatch"),
            (r"c(\d{1,6}){0,4}\.|(?:(?:ab){1,3}){2,6}b", 0, "search"),
            (r"\b(\w*\W+){1,3}\w*(a{1,5}){2,3}\.\s", 0, "search"),
            (r"b{1,3}(?:$((?<=a)(?:[ab]{0,3}){2,2}a)++|[ab](?=a(?>b*+[ab]a+)?)|a+?b{2,}?$)*c{0,2}?\Z"
             r"|c", re.A, "match"),
        )
        for pattern, flags, mode in cases:
            with self.subTest(pattern=pattern):
                self.assertNotSafe(pattern, flags, mode)

    def test_a_lead_character_before_a_nested_bounded_pair_repeat(self):
        # Full fuzz, 5,000 patterns, HEAD 54e7e0c, case 4494 (DOTALL):
        # re.match on "c" + "ab" * 9,999 ran past 2 s.
        self.assertNotSafe(r"c((?>a\d{0,2}\w){2,}|(?>c|(?<=a)\b([a-c]+[ ,]+)*[a-c]+-)\W"
                           r"|((?:ba{0,2}+[bc])(b{2,}+)c{1,3}?[ab]{2,}?)c{1,3}+)((?:ab){1,5}){1,6}!",
                           re.S, "match")


def _fingerprints_in_child(cases, hash_seed: str) -> list[str]:
    """hash_seed_fingerprint for each case, computed in a fresh interpreter whose
    str hashing (and so set and dict order) is fixed by PYTHONHASHSEED."""
    script = ("import json, sys\n"
              "from bench.fuzz import Case, hash_seed_fingerprint\n"
              "cases = [Case(*fields) for fields in json.load(sys.stdin)]\n"
              "print(json.dumps([hash_seed_fingerprint(case) for case in cases]))\n")
    fields = [[case.number, case.pattern, case.flags, case.mode] for case in cases]
    done = subprocess.run([sys.executable, "-c", script], input=json.dumps(fields), cwd=ROOT,
                          env={**os.environ, "PYTHONHASHSEED": hash_seed},
                          capture_output=True, text=True, check=True)
    return json.loads(done.stdout)


if __name__ == "__main__":
    unittest.main()
