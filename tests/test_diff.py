"""Tests for --diff: verified fixes written back into the user's own literals, as a diff."""
import ast
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from bench.demo_configobj import advisory_hunk
from hangproof import diff
from hangproof.model import Fix, Result, Verdict
from hangproof.scan import scan

REPO_ROOT = Path(__file__).resolve().parent.parent
APP = Path(__file__).resolve().parent / "fixtures" / "diff" / "app.py"


def apply_unified_diff(original: str, patch: str) -> str:
    """Apply a one-file unified diff in Python, checking every context and removed line."""
    old = io.StringIO(original, newline="").readlines()
    lines = io.StringIO(patch, newline="").readlines()
    result, position, index = [], 0, 0
    while index < len(lines):
        header = re.match(r"@@ -(\d+)(?:,(\d+))? \+\d+(?:,(\d+))? @@", lines[index])
        index += 1
        if header is None:
            continue
        old_count, new_count = int(header[2] or 1), int(header[3] or 1)
        start = int(header[1]) - 1 if old_count else int(header[1])
        result += old[position:start]
        position = start
        while old_count or new_count:
            tag, body = lines[index][0], lines[index][1:]
            index += 1
            if tag in " -":
                assert old[position] == body, (old[position], body)
                position, old_count = position + 1, old_count - 1
            if tag in " +":
                result.append(body)
                new_count -= 1
    return "".join(result + old[position:])


class RewriteLiteralTest(unittest.TestCase):
    def test_a_raw_literal_stays_raw_in_its_own_quotes(self):
        self.assertEqual(diff.rewrite_literal('r"^(a+)+$"', "^(?>a+)+$"), 'r"^(?>a+)+$"')
        self.assertEqual(diff.rewrite_literal("r'''^(c+)+$'''", "^(?>c+)+$"), "r'''^(?>c+)+$'''")
        self.assertEqual(diff.rewrite_literal('R"x"', "y"), 'R"y"')

    def test_a_plain_literal_stays_plain_with_its_backslashes_escaped(self):
        self.assertEqual(diff.rewrite_literal('"^(b\\\\d+)+$"', "^(?>b\\d+)+$"),
                         '"^(?>b\\\\d+)+$"')
        self.assertEqual(diff.rewrite_literal("u'x'", "y\n"), "u'y\\n'")

    def test_a_raw_literal_that_cannot_hold_the_text_falls_back_to_escaping(self):
        self.assertEqual(diff.rewrite_literal('r"x"', 'a"b'), '"a\\"b"')
        self.assertEqual(diff.rewrite_literal("r'x'", "ends\\"), "'ends\\\\'")

    def test_every_rewrite_reads_back_as_exactly_the_new_pattern(self):
        styles = ['r"x"', "r'x'", 'r"""x"""', "r'''x'''", '"x"', "'x'", '"""x"""', "u'x'"]
        values = ["", "\\", "a\\", "'", '"', "'''", '"""', "\x00", "\n", "\u2028", "é",
                  "(?>a+)+$", "\\d+'\"", "x'", 'x"']
        for style in styles:
            for value in values:
                with self.subTest(style=style, value=value):
                    written = diff.rewrite_literal(style, value)
                    self.assertIsNotNone(written)
                    self.assertEqual(ast.literal_eval(written), value)

    def test_text_that_is_no_string_literal_is_never_rewritten(self):
        self.assertIsNone(diff.rewrite_literal("name", "x"))


def verified(site, pattern: str, verified_for=("match",)) -> Result:
    """A stand-in check result: a measured hang with a rewrite verified for verified_for."""
    return Result(site.pattern, site.flags, site.modes[0], Verdict.HANGS_PROVEN,
                  fix=Fix(pattern, "atomic group", 0.0001, 500, 0, residual="safe",
                          verified_for=verified_for))


class PlanTest(unittest.TestCase):
    REWRITES = {"^(a+)+$": "^(?>a+)+$", "^(b\\d+)+$": "^(?>b\\d+)+$", "^(c+)+$": "^(?>c+)+$",
                "^(['x]+)+$": "^(?>['x\"]+)+$", "^(d+)+$": "^(?>d+)+$", "^(e+)+$": "^(?>e+)+$",
                "^(g+)+$": "^(?>g+)+$", "^(k+)+$": "^(?>k+)+$", r"\d+\.\d\d": r"\d++\.\d\d",
                "^(s+)+$": "^(?>s+)+$", "^(p+)+$": "^(?>p+)+$"}

    def setUp(self):
        self.found = scan(str(APP))
        self.checked = [(site, verified(site, self.REWRITES[site.pattern]))
                        for site in self.found.sites]
        self.patch, self.outcomes = diff.plan(str(APP), self.checked)

    def outcome(self, line: int) -> diff.SiteOutcome:
        return next(outcome for outcome in self.outcomes if outcome.line == line)

    def test_each_quoting_style_is_rewritten_in_place(self):
        patched = apply_unified_diff(APP.read_text(), self.patch).splitlines()
        self.assertEqual(patched[3], '_RAW = re.compile(r"^(?>a+)+$")')
        self.assertEqual(patched[4], '_PLAIN = re.compile("^(?>b\\\\d+)+$")')
        self.assertEqual(patched[5], "_TRIPLE = re.compile(r'''^(?>c+)+$''')")
        self.assertEqual(patched[6], '_QUOTES = re.compile("^(?>[\'x\\"]+)+$")')
        self.assertEqual(patched[7:], APP.read_text().splitlines()[7:])

    def test_what_cannot_be_rewritten_exactly_is_left_alone_with_a_reason(self):
        self.assertEqual(self.outcome(8).reason,
                         "the pattern is split over several adjacent literals")
        self.assertEqual(self.outcome(9).reason, "the pattern is an f-string")
        self.assertIn("comes from a name", self.outcome(19).reason)
        self.assertEqual(sum(outcome.rewritten for outcome in self.outcomes), 4)

    def test_a_fix_checked_only_for_one_search_does_not_replace_other_uses(self):
        self.assertEqual(self.outcome(12).reason, "fix not checked for .findall")
        self.assertEqual(self.outcome(13).reason, "fix not checked for .match with pos")
        self.assertEqual(self.outcome(11).reason, "fix not checked for an untraced use")
        # A public module name may be called with anything from another module.
        self.assertEqual(self.outcome(14).reason, "fix not checked for an untraced use")

    def test_a_findall_site_is_rewritten_once_the_fix_is_checked_for_finditer(self):
        price = next(site for site in self.found.sites if site.line == 12)
        patch, outcomes = diff.plan(str(APP), [(price, verified(price, r"\d++\.\d\d",
                                                                 ("search", "finditer")))])
        self.assertTrue(outcomes[0].rewritten, outcomes[0].reason)
        self.assertIn('+_PRICE = re.compile(r"\\d++\\.\\d\\d")', patch)

    def test_the_patched_file_reads_back_the_verified_patterns(self):
        with tempfile.TemporaryDirectory() as work:
            copy = Path(work, "app.py")
            copy.write_text(apply_unified_diff(APP.read_text(), self.patch))
            patterns = {site.pattern for site in scan(str(copy)).sites}
        self.assertLessEqual({"^(?>a+)+$", "^(?>b\\d+)+$", "^(?>c+)+$", "^(?>['x\"]+)+$"},
                             patterns)

    def test_only_a_measured_hang_with_a_verified_fix_is_rewritten(self):
        site = self.found.sites[0]
        unproven = Result(site.pattern, 0, "match", Verdict.CAN_HANG)
        unverified = Result(site.pattern, 0, "match", Verdict.HANGS_PROVEN,
                            fix=Fix("^a+$", "collapse", 0.1, 90, 10))
        for result, reason in ((unproven, "no measured hang, nothing to rewrite"),
                               (unverified, "the rewrite was not verified equivalent")):
            with self.subTest(reason=reason):
                patch, outcomes = diff.plan(str(APP), [(site, result)])
                self.assertEqual((patch, outcomes[0].reason), ("", reason))

    def test_a_partial_rewrite_is_never_written_into_the_code(self):
        site = self.found.sites[0]
        still_hangs = "partial: defuses the found attack, still hangs at 65,537 chars"
        partial = Result(site.pattern, 0, "match", Verdict.HANGS_PROVEN,
                         fix=Fix("^(?>a+)+$", "atomic group", 0.1, 6000, 0,
                                 shortfall=still_hangs, verified_for=("match",)))
        patch, outcomes = diff.plan(str(APP), [(site, partial)])
        self.assertEqual(patch, "")
        self.assertIn("a partial, not a fix", outcomes[0].reason)

    def test_a_last_line_without_newline_gets_the_marker_patch_needs(self):
        with tempfile.TemporaryDirectory() as work:
            source = Path(work, "tail.py")
            source.write_text('import re\nre.match(r"^(a+)+$", "a")')
            site = scan(str(source)).sites[0]
            patch, _ = diff.plan(str(source), [(site, verified(site, "^(?>a+)+$"))])
        self.assertTrue(patch.endswith("\\ No newline at end of file\n"), patch)


class DiffCommandTest(unittest.TestCase):
    """The real pipeline end to end: scan --diff, apply the diff, scan again."""

    SOURCE = 'import re\n\n_WORDS = re.compile(r"^(a+)+$")\n\n\ndef words(text):\n' \
             '    return _WORDS.match(text)\n'

    def run_hangproof(self, cwd: str, *args: str) -> subprocess.CompletedProcess:
        env = dict(os.environ, PYTHONPATH=str(REPO_ROOT), NO_COLOR="1")
        return subprocess.run([sys.executable, "-m", "hangproof", *args], capture_output=True,
                              text=True, cwd=cwd, env=env, timeout=300)

    def test_the_diff_applies_and_the_site_is_then_safe_or_its_residual_is_reported(self):
        with tempfile.TemporaryDirectory() as work:
            Path(work, "app.py").write_text(self.SOURCE)
            first = self.run_hangproof(work, "scan", ".", "--diff", "--budget", "0.2")
            self.assertEqual(first.returncode, 1, first.stderr)
            self.assertTrue(first.stdout.startswith("--- a/app.py\n+++ b/app.py\n"), first.stdout)
            self.assertIn("app.py:3  hangs-proven  rewritten", first.stderr)
            Path(work, "app.py").write_text(apply_unified_diff(self.SOURCE, first.stdout))
            again = self.run_hangproof(work, "scan", ".", "--json")
        site = json.loads(again.stdout)["sites"][0]
        self.assertNotEqual(site["result"]["pattern"], "^(a+)+$")
        if site["result"]["verdict"] != "safe":
            self.assertNotEqual(site["result"]["pumps"][0]["kind"], "exponential")

    def test_diff_and_json_cannot_be_combined(self):
        completed = self.run_hangproof(str(REPO_ROOT), "scan", str(APP), "--diff", "--json")
        self.assertEqual(completed.returncode, 2)
        self.assertIn("not allowed with", completed.stderr)




class UntracedUsesTest(unittest.TestCase):
    """A public compiled pattern may be called anyhow from other modules."""

    EVERY_SHAPE = ("search", "match", "fullmatch", "finditer", "search_from", "match_from",
                   "fullmatch_from")

    def plan_for_library(self, verified_for):
        with tempfile.TemporaryDirectory() as root:
            Path(root, "lib.py").write_text("import re\nX = re.compile(r'^(a+)+$')\n")
            Path(root, "app.py").write_text("from lib import X\n\n\ndef f(s):\n"
                                           "    return X.match(s)\n")
            site = next(site for site in scan(root).sites if site.file == "lib.py")
            result = Result(site.pattern, 0, "match", Verdict.HANGS_PROVEN,
                            fix=Fix("^(?>a+)+$", "atomic group", 0.0001, 3000, 0,
                                    verified_for=verified_for))
            return site, diff.plan(root, [(site, result)])

    def test_a_fix_verified_for_every_call_shape_is_applied_and_says_why_that_is_safe(self):
        site, (patch, outcomes) = self.plan_for_library(self.EVERY_SHAPE)
        self.assertIn(("an untraced use", "match_from"), site.uses)
        self.assertIn("+X = re.compile(r'^(?>a+)+$')", patch)
        self.assertTrue(outcomes[0].rewritten)
        self.assertEqual(outcomes[0].reason,
                         "verified for every call shape, so untraced uses are safe")

    def test_a_fix_missing_one_call_shape_leaves_an_untraced_site_alone(self):
        _, (patch, outcomes) = self.plan_for_library(self.EVERY_SHAPE[:-1])
        self.assertEqual(patch, "")
        self.assertEqual(outcomes[0].reason, "fix not checked for an untraced use")


class ConfigobjDemoTest(unittest.TestCase):
    """The README's scan --diff example keeps only the hunk for the advisory's regex."""

    def test_only_the_hunk_that_rewrites_the_advisory_regex_is_kept(self):
        diff = ("--- a/validate.py\n+++ b/validate.py\n"
                "@@ -10,1 +10,1 @@\n-    other = re.compile(r'(a+)+')\n"
                "+    other = re.compile(r'x')\n"
                "@@ -541,1 +541,1 @@\n-    _func_re = re.compile(r'(.+?)', re.DOTALL)\n"
                "+    _func_re = re.compile(r'(.)', re.DOTALL)\n")
        hunk = advisory_hunk(diff)
        self.assertTrue(hunk.startswith("--- a/validate.py\n+++ b/validate.py\n@@ -541,1"),
                        hunk)
        self.assertNotIn("other", hunk)

    def test_a_diff_without_the_advisory_regex_gives_nothing(self):
        self.assertIsNone(advisory_hunk("--- a/x.py\n+++ b/x.py\n@@ -1 +1 @@\n-a\n+b\n"))


if __name__ == "__main__":
    unittest.main()
