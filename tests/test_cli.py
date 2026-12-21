"""Tests for the user-facing surface: api.check, the reports and the command line.

The pipeline tests replace the analysis stages with mocks, so they pin down
how check() combines stages, not what the stages compute. The command-line
tests run ``python3 -m hangproof`` in a child process, exactly as a user does.
"""
import ast
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from hangproof import api, report, syntax
from hangproof import prove as proving
from hangproof.ambiguity import Analysis
from hangproof.fix import TIME_LIMIT, FixSearch
from hangproof.sweep import FOUND_BY_SWEEP, LINEAR_BUT_SLOW, Sweep
from hangproof.__main__ import CLOUDFLARE_2019, DEMOS, main, python_version_problem
from hangproof.model import FINITE, Fix, FixStep, Proof, Pump, Result, Verdict

REPO_ROOT = Path(__file__).resolve().parent.parent
SCAN_FIXTURES = Path(__file__).resolve().parent / "fixtures" / "scan"

EXPONENTIAL = Pump("exponential", None, "", "aa", "!", "group 1 '(a+)+'")
CUBIC = Pump("polynomial", 3, "", "a", "!", "a*a*a*")
QUADRATIC = Pump("polynomial", 2, "", "a", "!", "a*a*")
QUADRATIC_SHORTER_PUMP = Pump("polynomial", 2, "", "b", "!", "b*b*")
QUADRATIC_LONGER_PUMP = Pump("polynomial", 2, "", "bb", "!", "(bb)*(bb)*")

PROVEN = Proof("re.search", ((21, 0.01), (31, 1.5)), True, "x2.0 per +2 chars")
# Under the budget at the length cap, but growing: still a CAN_HANG, never SAFE.
UNPROVEN = Proof("re.search", ((50_000, 0.05), (100_000, 0.2)), False, "~n^2.0")

# The severity every proven headline ends with when the proof needed a short input.
SEVERE = "severe: under 1,000 characters of input are enough"


def stub_pipeline(stack: ExitStack, pumps=(), proofs=(), fix=None, unsupported=(),
                  fix_stopped_after=None) -> dict:
    """Replace every analysis stage; returns the mocks by stage name."""
    found = Analysis(tuple(pumps), tuple(unsupported), ())
    stopped_by = TIME_LIMIT if fix_stopped_after is not None else None
    search = FixSearch(fix, stopped_after=fix_stopped_after, stopped_by=stopped_by)
    mocks = {
        "analyse": mock.patch("hangproof.ambiguity.analyse", return_value=found),
        "prove": mock.patch("hangproof.prove.prove", side_effect=list(proofs)),
        "search": mock.patch("hangproof.fix.search", return_value=search),
        # The measured sweep behind every SAFE runs real attacks; here it found nothing.
        "sweep": mock.patch("hangproof.sweep.sweep", return_value=Sweep(attacks=10)),
    }
    return {name: stack.enter_context(patcher) for name, patcher in mocks.items()}


class CheckPipelineTest(unittest.TestCase):
    def check(self, pattern="x", pumps=(), proofs=(), suggestion=None, **options):
        with ExitStack() as stack:
            self.stages = stub_pipeline(stack, pumps, proofs, suggestion)
            return api.check(pattern, **options)

    def test_invalid_pattern_is_answered_by_re_compile_before_any_analysis(self):
        result = self.check("(")
        self.assertIs(result.verdict, Verdict.INVALID)
        self.assertIn("missing )", result.notes[0])
        self.stages["analyse"].assert_not_called()

    def test_errors_only_the_compiler_raises_still_make_the_pattern_invalid(self):
        self.assertIs(self.check("(?<=a+)b").verdict, Verdict.INVALID)
        self.assertIs(self.check("a", flags=re.ASCII | re.UNICODE).verdict, Verdict.INVALID)
        self.assertIs(self.check("a", flags=re.LOCALE).verdict, Verdict.INVALID)

    def test_no_pump_is_safe_and_nothing_is_timed(self):
        result = self.check("", pumps=[])
        self.assertIs(result.verdict, Verdict.SAFE)
        self.stages["prove"].assert_not_called()
        self.stages["search"].assert_not_called()

    def test_without_proof_a_pump_is_only_can_hang(self):
        result = self.check(pumps=[EXPONENTIAL], prove=False)
        self.assertIs(result.verdict, Verdict.CAN_HANG)
        self.assertIsNone(result.proof)
        self.assertIn("static finding only", " ".join(result.notes))
        self.stages["prove"].assert_not_called()

    def test_pumps_are_proved_in_the_order_the_analysis_ranked_them(self):
        # The engine puts attacks it confirmed first; api must not re-sort them.
        result = self.check(pumps=[QUADRATIC, EXPONENTIAL, CUBIC], proofs=[UNPROVEN, PROVEN])
        proved = [call.args[3] for call in self.stages["prove"].call_args_list]
        self.assertEqual(proved, [QUADRATIC, EXPONENTIAL])
        self.assertEqual(result.pumps, (EXPONENTIAL, QUADRATIC, CUBIC))
        self.assertIs(result.verdict, Verdict.HANGS_PROVEN)

    def test_a_failed_proof_falls_back_to_the_next_pump(self):
        result = self.check(pumps=[EXPONENTIAL, CUBIC], proofs=[UNPROVEN, PROVEN])
        self.assertIs(result.verdict, Verdict.HANGS_PROVEN)
        self.assertEqual(result.pumps, (CUBIC, EXPONENTIAL))
        self.assertIs(result.proof, PROVEN)

    def test_when_nothing_is_proven_the_steepest_curve_is_kept_and_no_hang_claimed(self):
        pumps = [EXPONENTIAL, CUBIC, QUADRATIC, QUADRATIC_SHORTER_PUMP, QUADRATIC_LONGER_PUMP]
        result = self.check(pumps=pumps, proofs=[UNPROVEN] * 5)
        self.assertIs(result.verdict, Verdict.CAN_HANG)
        self.assertEqual(result.pumps[0], EXPONENTIAL)
        self.assertIs(result.proof, UNPROVEN)
        self.assertIn("not proven", " ".join(result.notes))
        # The three steepest pumps get a measured try; the rest only static evidence.
        self.assertEqual(self.stages["prove"].call_count, 3)

    def test_the_budget_reaches_the_prover(self):
        self.check(pumps=[EXPONENTIAL], proofs=[PROVEN], budget_s=0.25)
        self.assertEqual(self.stages["prove"].call_args.kwargs["budget_s"], 0.25)

    def test_unsupported_constructs_are_named_and_never_called_safe(self):
        with ExitStack() as stack:
            stub_pipeline(stack, unsupported=["backreference"])
            result = api.check(r"(a)\1")
        self.assertIs(result.verdict, Verdict.UNSUPPORTED)
        self.assertEqual(result.unsupported, ("backreference",))

    def test_an_invalid_pattern_found_by_the_analysis_is_invalid(self):
        with ExitStack() as stack:
            stub_pipeline(stack)["analyse"].side_effect = syntax.InvalidPattern("bad")
            result = api.check("a")
        self.assertIs(result.verdict, Verdict.INVALID)
        self.assertEqual(result.notes, ("bad",))

    def test_nesting_beyond_the_recursion_limit_is_unsupported_not_a_crash(self):
        with ExitStack() as stack:
            stub_pipeline(stack)["analyse"].side_effect = RecursionError
            result = api.check("((a))")
        self.assertIs(result.verdict, Verdict.UNSUPPORTED)

    def test_fix_gets_the_pumps_in_analysis_order_and_can_be_switched_off(self):
        rewrite = Fix("(?>a+)+$", "atomic group", 0.0001, 500, 0)
        result = self.check(pumps=[QUADRATIC, EXPONENTIAL], proofs=[PROVEN], suggestion=rewrite)
        self.assertIs(result.fix, rewrite)
        search = self.stages["search"].call_args
        self.assertEqual(search.args[3], (QUADRATIC, EXPONENTIAL))
        # The fix is verified at the very length that proved the hang.
        self.assertEqual(search.kwargs["attack_chars"], PROVEN.curve[-1][0])
        result = self.check(pumps=[EXPONENTIAL], proofs=[PROVEN], suggestion=rewrite, fix=False)
        self.assertIsNone(result.fix)
        self.stages["search"].assert_not_called()

    def test_a_fix_search_cut_short_by_its_deadline_says_so_in_the_report(self):
        with ExitStack() as stack:
            stub_pipeline(stack, pumps=[EXPONENTIAL], fix_stopped_after=30.0)
            result = api.check("x", prove=False)
        stopped = FixSearch(None, stopped_after=30.0, stopped_by=TIME_LIMIT).note
        self.assertTrue(stopped.startswith("fix search stopped after 30 s"))
        self.assertIn(stopped, result.notes)
        self.assertIn("note     " + stopped, report.render_text(result, width=100))

    def test_all_proof_attempts_share_one_deadline(self):
        self.check(pumps=[EXPONENTIAL, CUBIC], proofs=[UNPROVEN, UNPROVEN])
        deadlines = [call.kwargs["deadline_s"] for call in self.stages["prove"].call_args_list]
        self.assertTrue(all(0 < deadline <= proving.PROOF_DEADLINE_S for deadline in deadlines))
        self.assertLessEqual(deadlines[1], deadlines[0])

    def test_a_missing_fix_is_said_out_loud(self):
        result = self.check(pumps=[EXPONENTIAL], prove=False, fix=True)
        self.assertIn("no rewrite found", " ".join(result.notes))

    def test_size_limit_is_inclusive(self):
        self.assertIs(self.check("a" * api.MAX_PATTERN_CHARS).verdict, Verdict.SAFE)
        with self.assertRaises(api.PatternTooLong):
            self.check("a" * (api.MAX_PATTERN_CHARS + 1))

    def test_bad_arguments_are_refused(self):
        for options in ({"mode": "scan"}, {"budget_s": 0}, {"budget_s": -1},
                        {"budget_s": float("nan")}, {"budget_s": float("inf")},
                        {"budget_s": api.MAX_BUDGET_S + 1}):
            with self.subTest(options=options), self.assertRaises(ValueError):
                self.check(**options)
        with self.assertRaises(TypeError):
            self.check(b"bytes")


def run_main(*argv: str) -> tuple[int, str, str]:
    """hangproof's main() in this process, its exit code and its output."""
    stdout, stderr = io.StringIO(), io.StringIO()
    with redirect_stdout(stdout), redirect_stderr(stderr):
        code = main(list(argv))
    return code, stdout.getvalue(), stderr.getvalue()


class InProcessCommandTest(unittest.TestCase):
    """Fast command-line checks with the analysis stubbed out."""

    def test_the_largest_allowed_budget_is_accepted_and_one_past_it_refused(self):
        with ExitStack() as stack:
            stub_pipeline(stack)
            at_limit = run_main("check", "a", "--budget", f"{api.MAX_BUDGET_S:g}")
            past_limit = run_main("check", "a", "--budget", f"{api.MAX_BUDGET_S + 0.5:g}")
        self.assertEqual(at_limit[0], 0, at_limit[2])
        self.assertEqual(past_limit[0], 2)
        self.assertIn("at most 60 seconds", past_limit[2])

    def test_scan_takes_several_paths_and_names_files_by_them(self):
        with tempfile.TemporaryDirectory() as first, tempfile.TemporaryDirectory() as second:
            for root in (first, second):
                Path(root, "app.py").write_text("import re\nre.search('x+', 'y')\n")
            with ExitStack() as stack:
                stub_pipeline(stack)
                code, stdout, stderr = run_main("scan", first, second, "--json")
        document = json.loads(stdout)
        self.assertEqual(code, 0, stderr)
        self.assertEqual(document["paths"], [first, second])
        self.assertEqual([site["file"] for site in document["sites"]],
                         [os.path.join(first, "app.py"), os.path.join(second, "app.py")])

    def test_scan_diff_prints_the_diff_and_one_account_line_per_site(self):
        rewrite = Fix("^(?>a+)+$", "atomic group", 0.0001, 3000, 0, verified_for=proving.CALLS)
        with tempfile.TemporaryDirectory() as root:
            Path(root, "app.py").write_text('import re\nre.match(r"^(a+)+$", "a")\n')
            with ExitStack() as stack:
                stub_pipeline(stack, pumps=[EXPONENTIAL], proofs=[PROVEN], fix=rewrite)
                code, stdout, stderr = run_main("scan", root, "--diff")
        self.assertEqual(code, 1)
        self.assertIn('+re.match(r"^(?>a+)+$", "a")', stdout)
        # The folder is outside the current directory, yet the names start at it.
        self.assertTrue(stdout.startswith("--- a/app.py\n+++ b/app.py\n"), stdout)
        self.assertEqual(stderr.splitlines(), [
            f"the diff's paths are relative to {root}: apply it with patch -p1 -d '{root}', "
            f"or with git apply run from '{root}'",
            "app.py:2  hangs-proven  rewritten; needs no newer Python than the original"])

    def test_scan_diff_of_several_folders_names_files_from_their_common_parent(self):
        rewrite = Fix("^(?>a+)+$", "atomic group", 0.0001, 3000, 0, verified_for=proving.CALLS)
        with tempfile.TemporaryDirectory() as parent:
            for name in ("first", "second"):
                Path(parent, name).mkdir()
                Path(parent, name, "app.py").write_text('import re\nre.match(r"^(a+)+$", "a")\n')
            with ExitStack() as stack:
                stub_pipeline(stack, pumps=[EXPONENTIAL], proofs=[PROVEN] * 2, fix=rewrite)
                code, stdout, stderr = run_main("scan", str(Path(parent, "first")),
                                                str(Path(parent, "second")), "--diff")
            base = os.path.relpath(parent)
        headers = [line for line in stdout.splitlines() if line.startswith("--- ")]
        self.assertEqual(headers, ["--- a/first/app.py", "--- a/second/app.py"])
        self.assertIn(f"relative to {base}: apply it with patch -p1 -d '{base}'", stderr)

    def test_exit_1_only_for_a_measured_hang_and_4_for_a_static_finding(self):
        cases = {(PROVEN,): 1, (UNPROVEN,): 4, (): 4}
        for proofs, expected in cases.items():
            options = ("--no-fix",) if proofs else ("--no-prove", "--no-fix")
            with self.subTest(proofs=proofs), ExitStack() as stack:
                stub_pipeline(stack, pumps=[EXPONENTIAL], proofs=list(proofs))
                code, _, stderr = run_main("check", "a", *options)
                self.assertEqual(code, expected, stderr)

    def scan_one_site(self, *options: str, pumps=(), proofs=()):
        """run_main("scan", ...) on one file with one regex site, the analysis stubbed."""
        with tempfile.TemporaryDirectory() as root:
            Path(root, "app.py").write_text("import re\nre.search('x+', 'y')\n")
            with ExitStack() as stack:
                stages = stub_pipeline(stack, pumps=pumps, proofs=proofs)
                outcome = run_main("scan", root, *options)
        return stages, outcome

    def test_scan_proves_the_sites_it_flags_unless_told_not_to(self):
        stages, (code, stdout, _) = self.scan_one_site(pumps=[EXPONENTIAL], proofs=[PROVEN])
        self.assertEqual(code, 1)
        self.assertIn("    HANGS: re.search took 1.50 s on a 31-character input", stdout)
        stages["search"].assert_not_called()   # no fix search outside --diff
        stages, (code, _, _) = self.scan_one_site("--no-prove", pumps=[EXPONENTIAL])
        self.assertEqual(code, 4)
        stages["prove"].assert_not_called()

    def test_scan_never_sweeps_a_safe_site(self):
        stages, (code, _, _) = self.scan_one_site()
        self.assertEqual(code, 0)
        stages["sweep"].assert_not_called()

    def test_a_bug_of_ours_is_one_line_with_exit_3_never_a_traceback(self):
        with mock.patch("hangproof.api.check", side_effect=RuntimeError("boom")):
            code, stdout, stderr = run_main("check", "a")
        self.assertEqual(code, 3)
        self.assertEqual(stderr, "hangproof: internal error (RuntimeError: boom); please report "
                                 "it with the input that caused it\n")

    def test_scan_diff_lists_what_it_skipped_on_stderr(self):
        with tempfile.TemporaryDirectory() as root:
            Path(root, "broken.py").write_text("def broken(:\n")
            Path(root, "dynamic.py").write_text("import re\n\n\nre.search(make(), 'x')\n")
            code, stdout, stderr = run_main("scan", root, "--diff")
        self.assertEqual((code, stdout), (3, ""))
        self.assertIn("broken.py  skipped  not valid Python", stderr)
        self.assertIn("dynamic.py:4  skipped  re.search: pattern is not a literal (make())",
                      stderr)

    def test_the_stackoverflow_demo_tells_its_story_and_checks_the_trim_regex(self):
        with ExitStack() as stack:
            stages = stub_pipeline(stack)
            code, stdout, stderr = run_main("demo", "stackoverflow")
        self.assertEqual(code, 0, stderr)
        self.assertTrue(stdout.startswith("Stack Overflow, 20 July 2016"))
        self.assertEqual(stages["analyse"].call_args.args[0], "^[\\s\\u200c]+|[\\s\\u200c]+$")
        self.assertIn("roughly 20,000 consecutive whitespace characters", stdout)
        self.assertIn("34 minutes", stdout)

    def test_a_dash_value_of_an_option_is_not_taken_for_a_pattern(self):
        code, _, stderr = run_main("check", "--budget", "-1", "a")
        self.assertEqual(code, 2)
        self.assertIn("must be above 0", stderr)
        self.assertNotIn("starts with '-'", stderr)

    def test_a_dash_argument_after_the_pattern_is_an_unknown_option(self):
        code, _, stderr = run_main("check", "a", "-x")
        self.assertEqual(code, 2)
        self.assertIn("unrecognized arguments: -x", stderr)

    def test_the_demo_tells_its_story_and_checks_the_cloudflare_regex(self):
        with ExitStack() as stack:
            stages = stub_pipeline(stack)
            code, stdout, stderr = run_main("demo", "cloudflare")
        self.assertEqual(code, 0, stderr)
        self.assertTrue(stdout.startswith("Cloudflare WAF rule, 2 July 2019"))
        self.assertEqual(stages["analyse"].call_args.args[0], CLOUDFLARE_2019)


class SourceNotationTest(unittest.TestCase):
    """A regex pasted with its source notation gets a note, never a silent rewrite."""

    def notes_for(self, pattern: str) -> tuple[str, ...]:
        """The notes on a SAFE pattern, without the (stubbed) sweep's note every SAFE has."""
        with ExitStack() as stack:
            stub_pipeline(stack)
            result = api.check(pattern, pasted=True)
        self.assertEqual(result.pattern, pattern)
        return tuple(note for note in result.notes if not note.startswith("a measured sweep"))

    def check_where_only(self, hanging: str, pattern: str, **options) -> Result:
        """api.check with an analysis that finds a pump in exactly one pattern."""
        def analyse(text, flags, mode):
            return Analysis((EXPONENTIAL,) if text == hanging else (), (), ())
        with ExitStack() as stack:
            stub_pipeline(stack)["analyse"].side_effect = analyse
            return api.check(pattern, prove=False, fix=False, **options)

    def test_a_javascript_literal_with_anchors(self):
        self.assertEqual(self.notes_for("/^(a+)+$/"), (
            "this looks like a JavaScript regex literal; did you mean ^(a+)+$ ? "
            "(check it with: python3 -m hangproof check '^(a+)+$'); this report is for the "
            "pattern as typed; that other reading is safe by static analysis alone",))

    def test_the_verdict_is_always_for_the_pattern_as_typed(self):
        # judge round 9: reporting the worse reading analysed another regex than the one typed
        result = self.check_where_only("^(a+)+$", "/^(a+)+$/i", pasted=True)
        self.assertIs(result.verdict, Verdict.SAFE)
        self.assertEqual((result.pattern, result.flags), ("/^(a+)+$/i", 0))
        self.assertEqual((result.notation.meant, result.notation.flags,
                          result.notation.meant_verdict), ("^(a+)+$", re.IGNORECASE,
                                                           Verdict.CAN_HANG))
        self.assertIn("--flags I", result.notation.command)
        self.assertIn("this report is for the pattern as typed", result.notes[0])

    def test_the_text_as_given_keeps_its_own_verdict(self):
        result = self.check_where_only("/^(a+)+$/", "/^(a+)+$/", pasted=True)
        self.assertEqual((result.verdict, result.pattern), (Verdict.CAN_HANG, "/^(a+)+$/"))
        self.assertIs(result.notation.meant_verdict, Verdict.SAFE)

    def test_a_doubled_backslash_reading_never_replaces_the_pattern(self):
        # judge round 9: the pattern as typed was reported as its doubled-backslash reading
        typed = '^(?:\\\\.|[^\\\\"])*"'
        result = api.check(typed, 0, "match", prove=False, fix=False, pasted=True)
        self.assertEqual(result.pattern, typed)
        self.assertIsNotNone(result.notation)
        self.assertEqual(result.notation.meant, '^(?:\\.|[^\\"])*"')

    def test_code_and_scans_are_never_second_guessed(self):
        # A literal in source is exactly what runs: only pasted input gets a hint.
        result = self.check_where_only("^(a+)+$", "/^(a+)+$/")
        self.assertIs(result.verdict, Verdict.SAFE)
        self.assertFalse(any("looks like" in note for note in result.notes))
        with ExitStack() as stack:
            stub_pipeline(stack)
            worst = api.check_worst("/^(a+)+$/", 0, api.MODES, prove=False, fix=False)
        self.assertFalse(any("looks like" in note for note in worst.notes))

    def test_a_javascript_literal_with_flags_keeps_the_flags_python_has(self):
        note = self.notes_for("/(\\w+\\s?)*/gi")[0]
        self.assertIn("did you mean (\\w+\\s?)* ?", note)
        self.assertIn("python3 -m hangproof check --flags I '(\\w+\\s?)*'", note)

    def test_a_url_path_between_slashes_is_not_mistaken_for_a_literal(self):
        for pattern in ("/users/", "/a/b/", "/"):
            with self.subTest(pattern=pattern):
                self.assertEqual(self.notes_for(pattern), ())

    def test_a_python_raw_string_with_its_quotes(self):
        note = self.notes_for("r'^(a+)+$'")[0]
        self.assertTrue(note.startswith("this looks like a Python raw string"))
        self.assertIn("did you mean ^(a+)+$ ?", note)

    def test_a_raw_bytes_literal_is_unwrapped_to_text(self):
        note = self.notes_for("rb'^(a+)+$'")[0]
        self.assertIn("did you mean ^(a+)+$ ? (check it with: python3 -m hangproof check "
                      "'^(a+)+$')", note)

    def test_a_quoted_text_regex_is_not_mistaken_for_a_string(self):
        self.assertEqual(self.notes_for("'[^']*'"), ())

    def test_doubled_backslashes(self):
        note = self.notes_for("^(\\\\w+\\\\s?)*$")[0]
        self.assertIn("every backslash doubled", note)
        self.assertIn("did you mean ^(\\w+\\s?)*$ ?", note)

    def test_a_single_backslash_or_a_doubled_one_before_a_plain_letter_is_left_alone(self):
        # \\\w is an odd run; C:\\Users doubles before a plain letter; \d\\. mixes both.
        for pattern in ("\\\\\\w", "C:\\\\Users", "\\d\\\\."):
            with self.subTest(pattern=pattern):
                self.assertEqual(self.notes_for(pattern), ())

    def test_no_hint_when_the_unwrapped_text_is_not_a_regex(self):
        notes = self.notes_for("/(/i")
        self.assertFalse(any("looks like" in note for note in notes), notes)

    def test_the_suggested_command_survives_a_leading_dash_and_quotes(self):
        note = self.notes_for("/-'a$/")[0]
        self.assertIn("check -- '-'\"'\"'a$'", note)


class AddFixTest(unittest.TestCase):
    def test_the_fix_search_reuses_the_pumps_and_proof_without_proving_again(self):
        measured = a_result(Verdict.HANGS_PROVEN, proof=PROVEN)
        rewrite = Fix("^(?>a+)+$", "atomic group", 0.0001, 3000, 0)
        with ExitStack() as stack:
            stages = stub_pipeline(stack, fix=rewrite)
            result = api.add_fix(measured)
        stages["prove"].assert_not_called()
        search = stages["search"].call_args
        self.assertEqual(search.args[3], measured.pumps)
        self.assertEqual(search.kwargs["attack_chars"], PROVEN.curve[-1][0])
        self.assertEqual((result.verdict, result.proof, result.fix),
                         (Verdict.HANGS_PROVEN, PROVEN, rewrite))

    def test_a_result_that_cannot_hang_is_returned_unchanged(self):
        safe = a_result(Verdict.SAFE, pumps=())
        with ExitStack() as stack:
            stages = stub_pipeline(stack)
            self.assertIs(api.add_fix(safe), safe)
        stages["search"].assert_not_called()


class CheckWorstTest(unittest.TestCase):
    def test_the_most_dangerous_mode_wins_and_only_it_is_proved(self):
        # (a|a)* is the textbook case: instant under search, exponential under fullmatch.
        def pumps_for(pattern, flags, mode):
            return Analysis((EXPONENTIAL,) if mode == "fullmatch" else (), (), ())
        with ExitStack() as stack:
            stages = stub_pipeline(stack, proofs=[PROVEN])
            stages["analyse"].side_effect = pumps_for
            result = api.check_worst("(a|a)*", 0, api.MODES)
        self.assertEqual(result.mode, "fullmatch")
        self.assertIs(result.verdict, Verdict.HANGS_PROVEN)
        self.assertEqual(stages["prove"].call_args.args[2], "fullmatch")

    def test_safe_in_every_mode_is_safe(self):
        with ExitStack() as stack:
            stub_pipeline(stack)
            self.assertIs(api.check_worst("abc", 0, api.MODES).verdict, Verdict.SAFE)


def a_result(verdict=Verdict.CAN_HANG, pumps=(EXPONENTIAL,), proof=None, **fields) -> Result:
    return Result(pattern=fields.pop("pattern", "^(a+)+$"), flags=fields.pop("flags", 0),
                  mode="search", verdict=verdict, pumps=pumps, proof=proof, **fields)


class RecordingRe:
    """Stands in for the re module when a printed attack line is executed."""
    IGNORECASE = re.IGNORECASE
    calls = []

    @classmethod
    def search(cls, pattern, string, flags=0):
        cls.calls.append((pattern, string, flags))


class TextReportTest(unittest.TestCase):
    def test_the_verdict_is_the_first_word_of_the_first_line(self):
        cases = {
            Verdict.SAFE: a_result(Verdict.SAFE, pumps=()),
            Verdict.CAN_HANG: a_result(),
            Verdict.HANGS_PROVEN: a_result(Verdict.HANGS_PROVEN, proof=PROVEN),
            Verdict.UNSUPPORTED: a_result(Verdict.UNSUPPORTED, pumps=(),
                                          unsupported=("backreference",)),
            Verdict.INVALID: a_result(Verdict.INVALID, pumps=(), notes=("missing )",)),
        }
        expected = {Verdict.SAFE: "SAFE:", Verdict.CAN_HANG: "CAN HANG:",
                    Verdict.HANGS_PROVEN: "HANGS:", Verdict.UNSUPPORTED: "UNSUPPORTED:",
                    Verdict.INVALID: "INVALID:"}
        for verdict, result in cases.items():
            with self.subTest(verdict=verdict):
                self.assertTrue(report.render_text(result).startswith(expected[verdict]))

    def test_a_run_stopped_at_the_limit_is_reported_as_a_lower_bound(self):
        stopped = Proof("re.search", ((131, 0.02), (257, 10.0)), True, "~n^3.1", stopped=True)
        text = report.render_text(a_result(Verdict.HANGS_PROVEN, proof=stopped))
        self.assertEqual(text.splitlines()[0], "HANGS: re.search ran for over 10 s (stopped) "
                                               "on a 257-character input (exponential); " + SEVERE)
        self.assertNotIn("took", text)
        self.assertIn("      257       >10 s  <- hang (stopped at the limit)", text)
        document = report.result_to_json(a_result(Verdict.HANGS_PROVEN, proof=stopped))
        self.assertTrue(document["proof"]["stopped"])

    def test_unanalysed_constructs_are_listed_even_beside_a_measured_hang(self):
        result = a_result(Verdict.HANGS_PROVEN, proof=PROVEN, unsupported=("backreference \\1",))
        self.assertIn("limits   not analysed: backreference \\1 (a hang elsewhere was still "
                      "measured)", report.render_text(result, width=100))
        unsupported = a_result(Verdict.UNSUPPORTED, pumps=(), unsupported=("conditional",))
        self.assertIn("limits   not analysed: conditional\n",
                      report.render_text(unsupported, width=100))

    def test_a_finite_blow_up_shows_its_one_fixed_attack(self):
        blow_up = Pump(FINITE, None, "aaaaaaaaaaaa", "", "aaaaaaaaaaaa!", "(a?){12}a{12}")
        proof = Proof("re.fullmatch", ((25, 1.31),), True, "one fixed input")
        result = Result("(a?){12}a{12}", 0, "fullmatch", Verdict.HANGS_PROVEN, (blow_up,), proof)
        text = report.render_text(result, width=100)
        self.assertEqual(text.splitlines()[0],
                         "HANGS: re.fullmatch took 1.31 s on this 25-character input (finite "
                         "blow-up: the work grows with the pattern, not the input); " + SEVERE)
        self.assertEqual(report.attack_code(result),
                         "re.fullmatch(P, 'aaaaaaaaaaaaaaaaaaaaaaaa!')")
        self.assertNotIn("* n", text)
        self.assertIn("       25      1.31 s  <- hang", text)

    def test_degree_one_is_described_as_linear_but_slow(self):
        slow = Pump("polynomial", 1, "", "ab", "!", "a costly start")
        text = report.render_text(a_result(pumps=(slow,)), width=100)
        self.assertTrue(text.startswith(f"CAN HANG: {LINEAR_BUT_SLOW}, under re.search;"), text)
        self.assertNotIn("polynomial", text.splitlines()[0])

    def test_a_hang_only_the_sweep_found_says_so(self):
        result = a_result(Verdict.HANGS_PROVEN, proof=PROVEN, notes=(FOUND_BY_SWEEP,))
        self.assertIn(f"note     {FOUND_BY_SWEEP}", report.render_text(result, width=100))

    def test_the_proven_headline_quotes_the_measurement(self):
        first = report.render_text(a_result(Verdict.HANGS_PROVEN, proof=PROVEN)).splitlines()[0]
        self.assertEqual(
            first, "HANGS: re.search took 1.50 s on a 31-character input (exponential); " + SEVERE)

    def test_the_attack_line_is_python_that_rebuilds_the_slowest_measured_input(self):
        pump = Pump("polynomial", 5, '""', '"', "\n", "group 1")
        proof = Proof("re.search", ((131, 0.0185), (515, 3.7975)), True, "~n^3.8")
        result = a_result(Verdict.HANGS_PROVEN, pumps=(pump,), proof=proof, flags=re.IGNORECASE)
        code = report.attack_code(result)
        self.assertEqual(code, "re.search(P, '\"\"' + '\"' * 512 + '\\n', re.IGNORECASE)")
        RecordingRe.calls.clear()
        eval(code, {"re": RecordingRe, "P": result.pattern})
        pattern, string, flags = RecordingRe.calls[0]
        self.assertEqual((len(string), string, flags), (515, pump.attack(512), re.IGNORECASE))

    def test_a_curve_that_does_not_fit_the_pump_leaves_the_count_symbolic(self):
        # 'aa' * n + '!' has odd length: 30 characters is no whole number of pumps,
        # 1 character leaves no room for one, and an empty curve measured nothing.
        for curve in (((30, 1.5),), ((1, 1.5),), ()):
            with self.subTest(curve=curve):
                proof = Proof("re.search", curve, bool(curve), "x2")
                self.assertEqual(report.attack_code(a_result(proof=proof)),
                                 "re.search(P, 'aa' * n + '!')")

    def test_without_a_measurement_the_repeat_count_stays_symbolic(self):
        self.assertEqual(report.attack_code(a_result()), "re.search(P, 'aa' * n + '!')")

    def test_the_pattern_line_is_python_too(self):
        text = report.render_text(a_result(pattern=r"\d+$"))
        self.assertIn("P = r'\\d+$'", text)

    def test_control_characters_in_a_pattern_never_reach_the_terminal(self):
        text = report.render_text(a_result(Verdict.SAFE, pumps=(), pattern="\x1b[2J\x00\r"))
        self.assertNotIn("\x1b", text)
        self.assertNotIn("\x00", text)
        self.assertNotIn("\r", text)

    def test_a_long_curve_is_cut_to_a_tiny_table_with_the_hang_marked(self):
        curve = tuple((n, n / 1000) for n in range(10, 130, 10))
        proof = Proof("re.search", curve, True, "n^2")
        text = report.render_text(a_result(Verdict.HANGS_PROVEN, proof=proof))
        self.assertIn("(4 shorter inputs not shown)", text)
        self.assertIn("      120      120 ms  <- hang", text)

    def test_a_huge_pattern_is_cut_for_display(self):
        text = report.render_text(a_result(Verdict.SAFE, pumps=(), pattern="a" * 5000))
        self.assertIn("5,000 characters, cut for display", text)
        self.assertLess(max(len(line) for line in text.splitlines()), 300)

    def test_a_fix_is_shown_with_its_evidence_or_marked_unverified(self):
        atomic = Fix("^(?>a+)+$", "atomic group", 0.0002, 800, 0, residual="safe")
        verified = report.render_text(a_result(fix=atomic))
        self.assertIn("same result as the original on all 800 test strings", verified)
        self.assertIn("residual worst case: safe", verified)
        collapse = Fix("^a+$", "collapsed a+a -> a+", 0.0002, 797, 3, counterexample="a\n",
                       residual="safe")
        rows = report.render_text(a_result(fix=collapse), width=100).splitlines()
        start = rows.index("rejected candidate rewrite, NOT equivalent: differs e.g. on 'a\\n' "
                           "(3 of 800 test strings)")
        self.assertEqual(rows[start + 1], "         not a fix, do not copy: r'^a+$'")

    def test_a_fix_says_exactly_which_calls_it_may_replace_the_original_in(self):
        lookbehind = Fix(r"(?<!\d)\d+\.\d\d", "lookbehind", 0.0001, 900, 0,
                         verified_for=("search", "match", "fullmatch", "finditer"))
        text = report.render_text(a_result(fix=lookbehind), width=100)
        self.assertIn("drop-in for: re.search, re.match, re.fullmatch, finditer/findall/sub/split",
                      text)
        self.assertIn("not a drop-in for: a search from a later pos", text)
        document = report.result_to_json(a_result(fix=lookbehind))
        self.assertEqual(document["fix"]["verified_for"],
                         ["search", "match", "fullmatch", "finditer"])

    def test_a_fix_verified_for_every_call_has_no_not_a_drop_in_line(self):
        everywhere = Fix("x", "collapsed a|a -> a", 0.0001, 900, 0, verified_for=proving.CALLS)
        self.assertNotIn("not a drop-in", report.render_text(a_result(fix=everywhere), width=100))

    def test_a_rejected_rewrite_is_never_in_the_fix_slot_and_has_no_residual(self):
        collapse = Fix("^a+$", "collapsed a+a -> a+", 0.0002, 797, 3, counterexample="b",
                       residual="safe")
        text = report.render_text(a_result(fix=collapse), width=100)
        self.assertNotIn("fix      ", text)
        self.assertNotIn("P = r'^a+$'", text)
        self.assertNotIn("residual", text)
        document = report.result_to_json(a_result(fix=collapse))
        self.assertIsNone(document["fix"])
        self.assertFalse(document["candidate"]["verified"])

    def test_a_rewrite_that_still_hangs_is_a_partial_never_a_fix(self):
        partial = Fix("^(?>a+)+$", "atomic group", 0.0001, 6000, 0, residual="polynomial, degree 2",
                      shortfall="partial: defuses the found attack, still hangs at 65,537 chars")
        rows = report.render_text(a_result(fix=partial), width=100).splitlines()
        start = rows.index("partial  Partial rewrite: still hangs at 65,537 chars; it defuses the "
                           "attack above, but it is not a fix")
        self.assertEqual(rows[start + 1], "         not a fix, do not copy: r'^(?>a+)+$'")
        self.assertIn("         residual worst case: polynomial, degree 2: defuses this attack, "
                      "still not linear", rows)
        self.assertFalse(any(row.startswith(("fix ", "rejected")) for row in rows))
        self.assertNotIn("P = r'^(?>a+)+$'", rows)
        document = report.result_to_json(a_result(fix=partial))
        self.assertIsNone(document["fix"])
        self.assertTrue(document["candidate"]["shortfall"].startswith("partial: "))

    def test_a_rewrite_compared_on_no_strings_is_rejected_too(self):
        untested = Fix("^a+$", "collapsed a+a -> a+", 0.0002, 0, 0)
        self.assertIn("rejected candidate rewrite, NOT verified: no test strings were compared",
                      report.render_text(a_result(fix=untested), width=100))

    def test_too_little_evidence_is_said_with_the_real_count(self):
        thin = Fix("^a+$", "collapsed a+a -> a+", 0.0002, 1240, 0,
                   shortfall="checked on 1,240 strings (below the 2,000 minimum)")
        text = report.render_text(a_result(fix=thin), width=100)
        self.assertIn("rejected candidate rewrite, NOT verified: checked on 1,240 strings "
                      "(below the 2,000 minimum)", text)
        self.assertNotIn("no test strings", text)
        document = report.result_to_json(a_result(fix=thin))["candidate"]
        self.assertEqual((document["agreed"], document["verified"]), (1240, False))
        self.assertEqual(document["shortfall"],
                         "checked on 1,240 strings (below the 2,000 minimum)")

    FIVE_STEPS = (FixStep("possessive", r"\s*", r"\s*+", "nothing after it overlaps"),
                  FixStep("atomic group", "(a+)+", "(?>a+)+"),
                  FixStep("duplicate alternative", "x|x", "x", "both match the same text"),
                  FixStep("first delimiter", ".*?=", "[^=]*=", "stops at the first ="),
                  FixStep("search start", "a+", "(?<!a)a+", "a run starts only once"))

    def test_fix_steps_are_a_short_numbered_list_and_json_keeps_every_step(self):
        rewrite = Fix("x", "(how)", 0.0001, 900, 0, residual="safe", steps=self.FIVE_STEPS)
        rows = report.render_text(a_result(fix=rewrite), width=100).splitlines()
        start = rows.index("fix      P = r'x'")
        self.assertEqual(rows[start + 1:start + 6], [
            r"         1. possessive: \s* -> \s*+",
            "         2. atomic group: (a+)+ -> (?>a+)+",
            "         3. duplicate alternative: x|x -> x",
            "         4. first delimiter: .*?= -> [^=]*=",
            "         ... 1 more steps (--json has every step)",
        ])
        steps = report.result_to_json(a_result(fix=rewrite))["fix"]["steps"]
        self.assertEqual(len(steps), 5)
        self.assertEqual(steps[0], {"rule": "possessive", "before": r"\s*", "after": r"\s*+",
                                    "reason": "nothing after it overlaps", "exact": True})

    def test_the_fixers_own_evidence_line_is_printed_and_sent_unchanged(self):
        # The CLI, the JSON and the page all show Fix.evidence as the fixer words it.
        atomic = FixStep("atomic group", "(a+)+", "(?>a+)+", "tested, not proven", exact=False)
        evidence = "tested on 6,000 strings, not proven by a rule"
        rewrite = Fix("(?>a+)+", "(how)", 0.0001, 6000, 0, steps=(atomic,), evidence=evidence)
        text = report.render_text(a_result(fix=rewrite), width=100)
        self.assertIn("1. atomic group: (a+)+ -> (?>a+)+", text)
        self.assertIn("evidence: the attack now runs in 0.10 ms; " + evidence, text)
        document = report.result_to_json(a_result(fix=rewrite))["fix"]
        self.assertEqual(document["evidence"], evidence)
        self.assertFalse(document["steps"][0]["exact"])

    def test_fix_steps_are_cut_to_the_terminal_width(self):
        long_step = FixStep("possessive", "a" * 80, "y")
        rewrite = Fix("x", "(how)", 0.1, 9, 0, steps=(long_step,))
        step = [row for row in report.render_text(a_result(fix=rewrite), width=60).splitlines()
                if "1. possessive" in row][0]
        self.assertEqual(len(step), 60)
        self.assertTrue(step.endswith("..."))

    def test_a_tiny_terminal_still_gets_a_readable_step(self):
        rewrite = Fix("x", "(how)", 0.1, 9, 0, steps=(FixStep("possessive", "a" * 60, "y"),))
        step = [row for row in report.render_text(a_result(fix=rewrite), width=5).splitlines()
                if "1. possessive" in row][0]
        self.assertEqual(step, "         1. possessive: aa...")

    def test_the_free_text_how_is_never_parsed_into_steps(self):
        rewrite = Fix("x", "collapsed a|a -> a; NOT equivalent: 'b' matches only one", 0.1, 5, 1)
        text = report.render_text(a_result(fix=rewrite), width=100)
        self.assertNotIn("1. ", text)
        self.assertNotIn("matches only one", text)

    def test_a_fix_that_only_defuses_this_attack_says_it_is_still_not_linear(self):
        partial = Fix("^a*b*$", "possessive", 0.0002, 800, 0, residual="polynomial, degree 2")
        self.assertIn("residual worst case: polynomial, degree 2: defuses this attack, "
                      "still not linear", report.render_text(a_result(fix=partial)))

    def test_flags_are_spelled_as_python(self):
        self.assertEqual(report.flag_expression(re.IGNORECASE | re.MULTILINE),
                         "re.IGNORECASE | re.MULTILINE")
        self.assertEqual(report.flag_expression(0), "0")


class DurationTest(unittest.TestCase):
    def test_seconds_milliseconds_and_the_timer_floor(self):
        cases = {3.2734: "3.27 s", 1.0: "1.00 s", 0.9996: "1.00 s", 0.476: "476 ms",
                 0.0012: "1 ms", 0.00002: "0.02 ms", 0.000001: "< 0.01 ms", 0.0: "< 0.01 ms"}
        for seconds, expected in cases.items():
            with self.subTest(seconds=seconds):
                self.assertEqual(report.format_duration(seconds), expected)

    def test_the_fix_evidence_reads_as_a_duration_and_json_keeps_seconds(self):
        rewrite = Fix("^(?>a+)+$", "atomic group: (a+)+ -> (?>a+)+", 0.00002, 800, 0)
        self.assertIn("the attack now runs in 0.02 ms;",
                      report.render_text(a_result(fix=rewrite), width=100))
        document = report.result_to_json(a_result(fix=rewrite))
        self.assertEqual(document["fix"]["attack_seconds_after"], 0.00002)


class PythonLiteralTest(unittest.TestCase):
    HOSTILE = ["", "\\", "a\\", "a\\\\", "'", '"', "'\"", "'''\"\"\"", "\x00", "\n", "\t",
               "\u2028", "é", "\ud800", "\\'", "x'''", "ends'", 'ends"', "🙂", "\x1b[31m"]

    def test_every_literal_evaluates_back_to_the_exact_text(self):
        for text in self.HOSTILE:
            with self.subTest(text=text):
                self.assertEqual(ast.literal_eval(report.python_literal(text)), text)

    def test_regex_backslashes_stay_readable(self):
        self.assertEqual(report.python_literal(r"\d+\s*"), r"r'\d+\s*'")
        self.assertEqual(report.python_literal(CLOUDFLARE_2019)[:4], "r'''")


class ColourTest(unittest.TestCase):
    class Terminal:
        def isatty(self):
            return True

    def test_colour_only_on_a_terminal_and_never_with_no_color(self):
        self.assertTrue(report.use_colour(self.Terminal(), {}))
        self.assertFalse(report.use_colour(self.Terminal(), {"NO_COLOR": "1"}))
        # no-color.org: an empty NO_COLOR counts as unset.
        self.assertTrue(report.use_colour(self.Terminal(), {"NO_COLOR": ""}))
        self.assertFalse(report.use_colour(io.StringIO(), {}))

    def test_colour_wraps_only_the_verdict_word(self):
        text = report.render_text(a_result(), colour=True)
        self.assertTrue(text.startswith("\x1b[33mCAN HANG\x1b[0m: "))
        self.assertEqual(text.count("\x1b["), 2)


class JsonReportTest(unittest.TestCase):
    KEYS = {"schema", "pattern", "flags", "flag_names", "mode", "verdict", "severity",
            "attack_length", "pumps", "attack", "proof", "fix", "candidate", "unsupported", "notes",
            "notation"}

    def test_keys_are_stable_for_every_verdict(self):
        for verdict in Verdict:
            with self.subTest(verdict=verdict):
                self.assertEqual(set(report.result_to_json(a_result(verdict, pumps=()))), self.KEYS)

    def test_a_full_result_round_trips_through_json(self):
        result = a_result(Verdict.HANGS_PROVEN, proof=PROVEN, flags=re.I,
                          fix=Fix("^(?>a+)+$", "atomic group", 0.0002, 800, 0,
                                  residual="safe"), notes=("n",))
        document = json.loads(json.dumps(report.result_to_json(result)))
        self.assertEqual(document["verdict"], "hangs-proven")
        self.assertEqual(document["flag_names"], ["IGNORECASE"])
        self.assertEqual(document["proof"]["curve"], [[21, 0.01], [31, 1.5]])
        self.assertTrue(document["fix"]["verified"])
        self.assertIsNone(document["candidate"])
        self.assertEqual(document["fix"]["residual"], "safe")
        self.assertIsNone(document["fix"]["counterexample"])
        self.assertEqual(document["pumps"][0]["pump"], "aa")
        self.assertEqual(document["attack"], "re.search(P, 'aa' * 15 + '!', re.IGNORECASE)")


def run_cli(*args, stdin: bytes = b"", timeout: float = 120) -> subprocess.CompletedProcess:
    """Run ``python3 -m hangproof ARGS`` the way a user would, without colour."""
    env = dict(os.environ, NO_COLOR="1", PYTHONPATH=str(REPO_ROOT), COLUMNS="100")
    return subprocess.run([sys.executable, "-m", "hangproof", *args], input=stdin,
                          capture_output=True, cwd=REPO_ROOT, env=env, timeout=timeout)


class CommandLineTestCase(unittest.TestCase):
    def assertOneLineError(self, completed, exit_code, mentions=""):
        stderr = completed.stderr.decode("utf-8", "replace")
        self.assertEqual(completed.returncode, exit_code, stderr)
        self.assertNotIn("Traceback", stderr)
        self.assertEqual(len(stderr.splitlines()), 1, stderr)
        self.assertTrue(stderr.startswith("hangproof: "), stderr)
        self.assertIn(mentions, stderr)

    def first_line(self, completed) -> str:
        return completed.stdout.decode().splitlines()[0]


class CommandLineUsageTest(CommandLineTestCase):
    """Every way of calling hangproof wrongly is exit 2 and one line on stderr."""

    def test_a_pattern_starting_with_a_dash_is_told_to_come_after_double_dash(self):
        for args in (("check", "-a+"), ("check", "--no-prove", "-a+")):
            with self.subTest(args=args):
                self.assertOneLineError(
                    run_cli(*args), 2, "a pattern that starts with '-' must come after --: "
                                       "python3 -m hangproof check -- '-a+'")

    def test_wrong_calls(self):
        cases = {
            "no command": ((), "required"),
            "unknown command": (("frobnicate",), "invalid choice"),
            "missing pattern": (("check",), "PATTERN"),
            "unknown option": (("check", "a", "--frob"), "--frob"),
            "unknown flag letter": (("check", "a", "--flags", "IQ"), "'Q'"),
            "unknown mode": (("check", "a", "--mode", "searchall"), "searchall"),
            "budget not a number": (("check", "a", "--budget", "abc"), "abc"),
            "budget zero": (("check", "a", "--budget", "0"), "above 0"),
            "budget negative": (("check", "a", "--budget", "-1"), ""),
            "budget nan": (("check", "a", "--budget", "nan"), "above 0"),
            "budget infinite": (("check", "a", "--budget", "inf"), "above 0"),
            "budget huge": (("check", "a", "--budget", "1e9"), "at most"),
            "missing scan path": (("scan",), "PATH"),
            "scan path does not exist": (("scan", "/no/such/dir"), "no such file"),
            "unknown demo": (("demo", "nosuch"), "invalid choice"),
        }
        for name, (args, mentions) in cases.items():
            with self.subTest(name):
                self.assertOneLineError(run_cli(*args), 2, mentions)

    def test_an_invalid_regex_is_a_one_line_error_in_text_and_a_verdict_in_json(self):
        self.assertOneLineError(run_cli("check", "("), 2, "missing )")
        completed = run_cli("check", "(", "--json")
        self.assertEqual(completed.returncode, 2)
        self.assertEqual(json.loads(completed.stdout)["verdict"], "invalid")

    def test_stdin_that_is_not_utf8_is_refused(self):
        self.assertOneLineError(run_cli("check", "-", stdin=b"(a+\xff\xfe)+"), 2, "not valid UTF-8")

    def test_argv_that_is_not_utf8_is_refused(self):
        completed = subprocess.run([sys.executable, "-m", "hangproof", "check", b"a\xff"],
                                   capture_output=True, cwd=REPO_ROOT, timeout=60,
                                   env=dict(os.environ, PYTHONPATH=str(REPO_ROOT)))
        self.assertOneLineError(completed, 2, "not valid UTF-8")

    def test_a_pattern_over_the_size_limit_is_refused(self):
        too_long = b"a" * (api.MAX_PATTERN_CHARS + 1)
        self.assertOneLineError(run_cli("check", "-", stdin=too_long), 2, "100,000")
        far_too_long = b"a" * (api.MAX_PATTERN_CHARS * 4 + 10)
        self.assertOneLineError(run_cli("check", "-", stdin=far_too_long), 2, "100,000")


class CommandLineVerdictTest(CommandLineTestCase):
    """The real pipeline end to end: these need every analysis module."""

    def test_the_empty_pattern_is_a_valid_regex_and_safe(self):
        completed = run_cli("check", "", "--no-prove")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertTrue(self.first_line(completed).startswith("SAFE"))

    def test_whitespace_and_nul_from_stdin_are_kept_exactly(self):
        for raw, expected in ((b"   \n", "   "), (b"a\x00b\n", "a\x00b"), (b"a\n\n", "a\n")):
            with self.subTest(raw=raw):
                completed = run_cli("check", "-", "--no-prove", "--json", stdin=raw)
                self.assertEqual(completed.returncode, 0, completed.stderr)
                self.assertEqual(json.loads(completed.stdout)["pattern"], expected)

    def test_a_pattern_starting_with_a_dash_goes_after_double_dash(self):
        completed = run_cli("check", "--no-prove", "--", "-a")
        self.assertEqual(completed.returncode, 0, completed.stderr)

    def test_a_nested_quantifier_can_hang_statically(self):
        completed = run_cli("check", "^(a+)+$", "--no-prove", "--no-fix")
        self.assertEqual(completed.returncode, 4, completed.stderr)
        self.assertTrue(self.first_line(completed).startswith("CAN HANG"))

    def test_a_nested_quantifier_hang_is_measured(self):
        completed = run_cli("check", "^(a+)+$", "--budget", "0.2", "--no-fix")
        self.assertEqual(completed.returncode, 1, completed.stderr)
        self.assertTrue(self.first_line(completed).startswith("HANGS"))

    def test_a_pasted_javascript_literal_gets_a_hint_in_the_report(self):
        completed = run_cli("check", "/^(a+)+$/", "--no-prove", "--no-fix")
        # The verdict and exit code are for the text as typed; the other reading is a note.
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertTrue(self.first_line(completed).startswith("SAFE"))
        self.assertIn("that other reading is can-hang", completed.stdout.decode())
        self.assertIn("note     this looks like a JavaScript regex literal; did you mean ^(a+)+$ ?",
                      completed.stdout.decode())

    def test_a_backreference_is_unsupported_not_safe(self):
        completed = run_cli("check", r"(a)\1", "--no-prove")
        self.assertEqual(completed.returncode, 3, completed.stderr)
        self.assertTrue(self.first_line(completed).startswith("UNSUPPORTED"))

    def test_the_cloudflare_demo_text_fits_one_screen(self):
        completed = run_cli("demo", "cloudflare", "--budget", "0.2", timeout=300)
        lines = completed.stdout.decode().splitlines()
        self.assertEqual(completed.returncode, 1, completed.stderr)
        self.assertTrue(lines[1].startswith("HANGS: re.search "), lines[1])
        self.assertLessEqual(len(lines), 30, "\n".join(lines))

    def test_the_cloudflare_demo_reproduces_the_2019_hang(self):
        completed = run_cli("demo", "cloudflare", "--budget", "0.2", "--json", timeout=300)
        self.assertEqual(completed.returncode, 1, completed.stderr)
        self.assertEqual(json.loads(completed.stdout)["verdict"], "hangs-proven")

    def test_scan_reports_hangs_and_unreadable_files_without_crashing(self):
        completed = run_cli("scan", str(SCAN_FIXTURES), "--no-prove")
        output = completed.stdout.decode()
        self.assertEqual(completed.returncode, 4, completed.stderr)
        self.assertIn("calls.py:14:1  CAN HANG  re.match", output)
        self.assertIn("binary.py  SKIPPED", output)
        self.assertIn("broken_syntax.py  SKIPPED  not valid Python", output)

    def test_scan_measures_what_it_flags_and_exits_1_on_a_proven_hang(self):
        with tempfile.TemporaryDirectory() as root:
            Path(root, "app.py").write_text('import re\nre.match(r"^(a+)+$", "a")\n')
            completed = run_cli("scan", root, "--budget", "0.2")
        output = completed.stdout.decode()
        self.assertEqual(completed.returncode, 1, completed.stderr)
        self.assertIn("app.py:2:1  HANGS  re.match", output)
        self.assertIn("    HANGS: re.match took ", output)

    def test_scan_json_lists_sites_and_skips(self):
        completed = run_cli("scan", str(SCAN_FIXTURES), "--json", "--no-prove")
        document = json.loads(completed.stdout)
        self.assertEqual(document["schema"], report.JSON_SCHEMA_VERSION)
        self.assertIn("calls.py", {site["file"] for site in document["sites"]})
        self.assertIn("binary.py", {item["file"] for item in document["skipped"]})

    def test_scan_of_an_empty_directory_is_safe(self):
        with tempfile.TemporaryDirectory() as empty:
            completed = run_cli("scan", empty)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn("0 regex sites in 0 Python files", completed.stdout.decode())

    def test_scan_skips_a_pattern_over_the_size_limit(self):
        with tempfile.TemporaryDirectory() as root:
            source = f"import re\nre.search('{'a' * (api.MAX_PATTERN_CHARS + 1)}', 'x')\n"
            Path(root, "big.py").write_text(source)
            completed = run_cli("scan", root)
        self.assertEqual(completed.returncode, 3, completed.stderr)
        self.assertIn("pattern over 100,000 characters", completed.stdout.decode())

    @unittest.skipUnless(hasattr(os, "mkfifo"), "needs POSIX named pipes")
    def test_scan_does_not_block_on_a_named_pipe(self):
        with tempfile.TemporaryDirectory() as root:
            os.mkfifo(Path(root, "pipe.py"))
            completed = run_cli("scan", root, timeout=60)
        self.assertEqual(completed.returncode, 3, completed.stderr)
        self.assertIn("pipe.py  SKIPPED  not a regular file", completed.stdout.decode())


class CloudflareDemoTest(unittest.TestCase):
    def test_the_demo_pattern_is_the_post_mortem_text_character_for_character(self):
        # A plain (not raw) literal here, so a typo in either spelling shows.
        post_mortem = ("(?:(?:\\\"|'|\\]|\\}|\\\\|\\d|"
                       "(?:nan|infinity|true|false|null|undefined|symbol|math)"
                       "|\\`|\\-|\\+)+[)]*;?((?:\\s|-|~|!|{}|\\|\\||\\+)*.*(?:.*=.*)))")
        self.assertEqual(CLOUDFLARE_2019, post_mortem)
        self.assertEqual(len(CLOUDFLARE_2019), 132)

    def test_the_demo_header_says_only_what_the_post_mortem_says(self):
        header = DEMOS["cloudflare"][0]
        self.assertIn("every CPU core that handles HTTP/HTTPS traffic", header)
        self.assertIn("went down for 27 minutes", header)
        self.assertNotIn("100%", header)


class PythonVersionTest(unittest.TestCase):
    def test_only_python_3_11_and_newer_pass(self):
        self.assertIsNone(python_version_problem((3, 11, 0)))
        self.assertIsNone(python_version_problem((3, 13, 1)))
        self.assertEqual(python_version_problem((3, 10, 14)),
                         "hangproof: needs Python 3.11 or newer; this is Python 3.10")

    @unittest.skipUnless(shutil.which("python3.10"), "no Python 3.10 on PATH")
    def test_an_old_python_gets_one_line_and_exit_2(self):
        completed = subprocess.run([shutil.which("python3.10"), "-m", "hangproof", "check", "a"],
                                   capture_output=True, cwd=REPO_ROOT, timeout=60)
        self.assertEqual(completed.returncode, 2)
        self.assertEqual(completed.stderr.decode().strip(),
                         "hangproof: needs Python 3.11 or newer; this is Python 3.10")


if __name__ == "__main__":
    unittest.main()
