"""Tests for the source scanner, on tiny fixture files and hostile temporary trees."""
import json
import os
import re
import tempfile
import unittest
from unittest import mock
from pathlib import Path

from hangproof import report
from hangproof.api import MODES
from hangproof.model import Pump, Result, Verdict
from hangproof.scan import Site, Skipped, scan

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "scan"
FIND_ME = 'import re\nre.search("find-me", "x")\n'


def sites_in(found, file):
    return [site for site in found.sites if site.file == file]


class FixtureTreeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.found = scan(str(FIXTURES))

    def test_direct_calls_in_every_literal_form(self):
        summary = [(site.line, site.pattern, site.flags, site.modes, site.call)
                   for site in sites_in(self.found, "calls.py")]
        self.assertEqual(summary, [
            (6, r"\d+$", 0, ("search",), "re.search"),
            (7, "ab", 0, ("match",), "rx.match"),
            (8, "(x|y)+", 0, ("fullmatch",), "fullmatch"),
            (9, "a+", re.M | re.S, ("search",), "re.sub"),
            (10, "b+", re.I, ("search",), "re.findall"),
            (11, r"\s*,\s*", re.X, ("search",), "re.split"),
            (12, "c+", 0, ("fullmatch",), "re.compile"),
            (13, "m+", 0, ("search",), "make"),
            (14, r"^(a+)+$", 0, ("match",), "re.match"),
            (15, "d+", 0, ("search",), "re.search"),
        ])

    def test_columns_are_one_based(self):
        self.assertEqual({site.col for site in sites_in(self.found, "calls.py")}, {1})

    def test_compiled_patterns_are_traced_to_the_methods_called_on_them(self):
        by_pattern = {site.pattern: site for site in sites_in(self.found, "traced.py")}
        self.assertEqual(by_pattern[r"\w+"].flags, re.I)
        self.assertEqual(by_pattern[r"\w+"].note,
                         "used as .findall (line 11); uses from other modules are not traced, "
                         "so search, match and fullmatch were all checked")
        self.assertEqual(by_pattern[r"\s+"].modes, ("match", "fullmatch"))
        self.assertEqual(by_pattern[r"\s+"].note, "used as .match (line 15), .fullmatch (line 16)")
        self.assertEqual(by_pattern["k+"].modes, ("match",))
        self.assertEqual(by_pattern["v+"].modes, ("fullmatch",))

    def test_a_public_module_pattern_is_checked_in_every_mode(self):
        # Another module may call WORD.fullmatch, which can hang where this
        # file's own .findall cannot.
        by_pattern = {site.pattern: site for site in sites_in(self.found, "traced.py")}
        self.assertEqual(by_pattern[r"\w+"].modes, MODES)

    def test_a_pattern_whose_use_is_not_traced_is_checked_in_every_mode(self):
        by_pattern = {site.pattern: site for site in sites_in(self.found, "traced.py")}
        self.assertEqual(by_pattern["leak"].modes, MODES)
        self.assertIn("passed on or stored", by_pattern["leak"].note)
        self.assertEqual(by_pattern["unused"].modes, MODES)
        self.assertIn("no method is called", by_pattern["unused"].note)

    def test_calls_that_cannot_be_analysed_are_skipped_never_dropped(self):
        self.assertEqual(sites_in(self.found, "skipped.py"), [])
        reasons = {item.line: item.reason for item in self.found.skipped
                   if item.file == "skipped.py"}
        self.assertEqual(sorted(reasons), [5, 6, 7, 8, 9, 10, 11])
        self.assertIn("not a literal (PATTERN)", reasons[5])
        self.assertIn("not a literal", reasons[6])
        self.assertIn("bytes pattern", reasons[7])
        self.assertIn("flags are not a literal (FLAGS)", reasons[8])
        self.assertIn("pattern not given literally", reasons[9])
        self.assertIn("pattern not given literally", reasons[10])
        self.assertIn("flags unknown", reasons[11])

    def test_a_name_bound_once_to_a_literal_is_followed_to_it(self):
        sites = sites_in(self.found, "constants.py")
        summary = [(site.line, site.pattern_line, site.pattern, site.modes) for site in sites]
        self.assertEqual(summary, [(11, 10, r"\d+$", ("search",)),
                                   (15, 4, "(a|b)+c", ("fullmatch",)),
                                   (46, 43, "(z+)+$", ("search",))])
        self.assertEqual(sites[1].note, "pattern is MODULE_PATTERN, bound at line 4")

    def test_a_rebound_name_or_a_parameter_is_not_guessed(self):
        reasons = {item.line: item.reason for item in self.found.skipped
                   if item.file == "constants.py"}
        self.assertEqual(reasons, {19: "re.match: pattern is not a literal (REBOUND)",
                                   23: "re.match: pattern is not a literal (pattern)",
                                   32: "re.search: pattern is not a literal (hidden)",
                                   39: "re.search: pattern is not a literal (CLASS_PATTERN)"})

    def test_scoping_decides_which_bindings_a_call_can_see(self):
        # A sibling function's local and a class body's name are invisible to the
        # call (lines 32 and 39); an enclosing function's local is visible (line 46).
        skipped_lines = {item.line for item in self.found.skipped if item.file == "constants.py"}
        site_lines = {site.line for site in sites_in(self.found, "constants.py")}
        self.assertLessEqual({32, 39}, skipped_lines)
        self.assertIn(46, site_lines)

    def test_an_inline_literal_starts_on_the_line_of_its_call(self):
        self.assertTrue(all(site.pattern_line == site.line
                            for site in sites_in(self.found, "calls.py")))

    def test_re_from_a_star_import_is_still_re(self):
        self.assertEqual([site.pattern for site in sites_in(self.found, "star.py")],
                         ["<p>(.*?)</p>"])

    def test_each_use_records_the_call_shape_a_rewrite_must_be_checked_for(self):
        uses = {site.line: site.uses for site in sites_in(self.found, "calls.py")}
        self.assertEqual(uses[6], (("re.search", "search"),))
        self.assertEqual(uses[10], (("re.findall", "finditer"),))
        self.assertEqual(uses[12], ((".fullmatch", "fullmatch"),))
        traced = {site.pattern: site.uses for site in sites_in(self.found, "traced.py")}
        self.assertEqual(traced[r"\s+"], ((".match", "match"), (".fullmatch", "fullmatch")))
        self.assertIn(("an untraced use", "finditer"), traced[r"\w+"])

    def test_another_engine_named_re_is_not_mistaken_for_re(self):
        self.assertEqual(sites_in(self.found, "not_re.py"), [])

    def test_a_coding_cookie_is_honoured(self):
        self.assertEqual([site.pattern for site in sites_in(self.found, "latin1.py")], ["café+"])

    def test_binary_and_broken_files_are_reported_and_the_scan_goes_on(self):
        whole_file = {item.file: item.reason for item in self.found.skipped if item.line == 0}
        self.assertIn("null bytes", whole_file["binary.py"])
        self.assertIn("not valid Python", whole_file["broken_syntax.py"])
        self.assertEqual(self.found.files_scanned, 8)

    def test_hidden_virtualenv_and_installed_code_is_not_scanned(self):
        files = ({site.file for site in self.found.sites}
                 | {item.file for item in self.found.skipped})
        self.assertEqual(files, {"calls.py", "traced.py", "skipped.py", "latin1.py", "binary.py",
                                 "broken_syntax.py", "constants.py", "star.py",
                                 os.path.join("pkg", "nested.py")})

    def test_order_is_stable_files_then_lines(self):
        files = [site.file for site in self.found.sites]
        self.assertEqual(files[-1], os.path.join("pkg", "nested.py"))
        self.assertEqual(scan(str(FIXTURES)), self.found)


class SingleFileTest(unittest.TestCase):
    def test_a_file_path_is_scanned_under_the_name_given(self):
        path = str(FIXTURES / "calls.py")
        found = scan(path)
        self.assertEqual({site.file for site in found.sites}, {path})
        self.assertEqual(found.files_scanned, 1)

    def test_a_missing_path_is_an_error_not_an_empty_scan(self):
        with self.assertRaises(FileNotFoundError):
            scan(str(FIXTURES / "no-such-file.py"))


class SeveralPathsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.first, self.second = Path(self.tmp.name, "first"), Path(self.tmp.name, "second")
        for root in (self.first, self.second):
            (root / "sub").mkdir(parents=True)
            (root / "sub" / "app.py").write_text(FIND_ME)

    def test_each_name_says_which_path_it_was_found_under(self):
        found = scan(str(self.first), str(self.second))
        self.assertEqual([site.file for site in found.sites],
                         [os.path.join(str(self.first), "sub", "app.py"),
                          os.path.join(str(self.second), "sub", "app.py")])
        self.assertEqual(found.files_scanned, 2)

    def test_a_file_reached_through_several_paths_is_scanned_once(self):
        app = self.first / "sub" / "app.py"
        found = scan(str(self.first), str(self.first / "sub"), str(app), str(self.first))
        self.assertEqual(len(found.sites), 1)
        self.assertEqual(found.files_scanned, 1)

    def test_one_missing_path_stops_the_scan_before_it_starts(self):
        with self.assertRaises(FileNotFoundError):
            scan(str(self.first), str(Path(self.tmp.name, "absent")))


class HostileTreeTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name, "root")
        self.root.mkdir()

    def tearDown(self):
        for path in Path(self.tmp.name).rglob("*"):
            if not path.is_symlink():
                path.chmod(0o700)
        self.tmp.cleanup()

    def write(self, relative: str, text: str = FIND_ME) -> Path:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def test_a_symlink_out_of_the_root_is_not_followed(self):
        outside = Path(self.tmp.name, "outside.py")
        outside.write_text(FIND_ME)
        (self.root / "link.py").symlink_to(outside)
        found = scan(str(self.root))
        self.assertEqual(found.sites, ())
        self.assertIn("symlink to outside", found.skipped[0].reason)

    def test_a_symlinked_directory_is_not_walked(self):
        outside = Path(self.tmp.name, "outside")
        outside.mkdir()
        (outside / "deep.py").write_text(FIND_ME)
        (self.root / "linked").symlink_to(outside, target_is_directory=True)
        self.assertEqual(scan(str(self.root)).sites, ())

    def test_a_symlink_inside_the_root_is_followed_but_its_file_scanned_once(self):
        self.write("real.py")
        (self.root / "alias.py").symlink_to(self.root / "real.py")
        found = scan(str(self.root))
        self.assertEqual([site.file for site in found.sites], ["alias.py"])
        self.assertEqual(found.files_scanned, 1)

    def test_node_modules_is_not_scanned_and_a_directory_named_py_is_walked(self):
        self.write("node_modules/dependency.py")
        self.write("odd.py/inner.py")
        self.assertEqual([site.file for site in scan(str(self.root)).sites],
                         [os.path.join("odd.py", "inner.py")])

    @unittest.skipIf(os.name != "posix" or os.geteuid() == 0, "root can read anything")
    def test_unreadable_files_and_directories_are_reported(self):
        self.write("locked.py").chmod(0)
        self.write("closed/inside.py")
        (self.root / "closed").chmod(0)
        reasons = {item.file: item.reason for item in scan(str(self.root)).skipped}
        self.assertIn("cannot read", reasons["locked.py"])
        self.assertIn("cannot read directory", reasons["closed"])

    def test_flags_given_by_position_are_read_where_each_function_takes_them(self):
        self.write("positional.py", "import re\nimport re as rx\n"
                   "re.finditer('a', text, re.I)\n"
                   "re.findall('b', text, rx.M)\n"
                   "re.split('c', text, 0, re.S)\n"
                   "re.sub('d', '', text, 0, re.RegexFlag.X)\n")
        flags = {site.pattern: site.flags for site in scan(str(self.root)).sites}
        self.assertEqual(flags, {"a": re.I, "b": re.M, "c": re.S, "d": re.X})

    def test_a_flag_name_on_another_object_is_not_taken_for_re(self):
        self.write("other.py", "import re\nre.search('a', text, other.I)\n"
                               "re.search('b', text, re.NOT_A_FLAG)\n")
        found = scan(str(self.root))
        self.assertEqual(found.sites, ())
        self.assertEqual([item.reason for item in found.skipped],
                         ["re.search: flags are not a literal (other.I)",
                          "re.search: flags are not a literal (re.NOT_A_FLAG)"])

    def test_the_file_size_limit_is_inclusive(self):
        source = "import re\nre.search('x', 'y')\n"
        self.write("at_limit.py", source)
        self.write("over_limit.py", source + "#")
        with mock.patch("hangproof.scan.MAX_FILE_BYTES", len(source)):
            found = scan(str(self.root))
        self.assertEqual([site.file for site in found.sites], ["at_limit.py"])
        self.assertEqual([(item.file, item.reason) for item in found.skipped],
                         [("over_limit.py", f"larger than {len(source):,} bytes")])

    def test_absurdly_nested_source_is_skipped_not_a_crash(self):
        self.write("parens.py", "x = " + "(" * 5000 + "1" + ")" * 5000 + "\n")
        self.write("unary.py", "x = " + "-" * 200_000 + "1\n")
        found = scan(str(self.root))
        self.assertEqual(found.files_scanned + len(found.skipped), 2)

    def test_a_pathologically_deep_expression_is_skipped_not_a_crash(self):
        deep_pattern = " + ".join(["p"] * 20_000)
        self.write("deep.py", f"import re\nre.search({deep_pattern}, 'x')\n")
        found = scan(str(self.root))
        self.assertEqual(found.sites, ())
        self.assertTrue(found.skipped)

    def test_a_position_argument_makes_its_own_call_shape(self):
        self.write("positions.py", "import re\n_P = re.compile('a')\n\n\ndef f(text):\n"
                                   "    return _P.search(text, 3), _P.match(text, endpos=2), "
                                   "_P.findall(text)\n")
        site = scan(str(self.root)).sites[0]
        self.assertEqual(site.uses, ((".search with pos", "search_from"),
                                     (".match with pos", "match_from"), (".findall", "finditer")))

    def test_a_lone_surrogate_in_a_literal_survives_to_the_report(self):
        self.write("surrogate.py", 'import re\nre.search("\\ud800+", "x")\n')
        site = scan(str(self.root)).sites[0]
        self.assertEqual(site.pattern, "\ud800+")
        result = Result(site.pattern, 0, "search", Verdict.SAFE)
        text = report.render_scan_text([(site, result)], [], 1)
        self.assertNotIn("\ud800", text)
        json.dumps(report.scan_to_json(str(self.root), [(site, result)], []), ensure_ascii=True)


class ScanReportRenderingTest(unittest.TestCase):
    SAFE_SITE = Site("a.py", 3, 5, "abc", 0, ("search",), "re.search")
    RISKY_SITE = Site("b.py", 7, 1, "^(a+)+$", 0, MODES, "re.compile", "no method is called on it")
    PUMP = Pump("exponential", None, "", "a", "!", "group 1")

    def checked(self):
        return [(self.SAFE_SITE, Result("abc", 0, "search", Verdict.SAFE)),
                (self.RISKY_SITE,
                 Result("^(a+)+$", 0, "fullmatch", Verdict.CAN_HANG, (self.PUMP,)))]

    def test_one_line_per_safe_site_and_evidence_under_risky_ones(self):
        lines = report.render_scan_text(self.checked(), [Skipped("c.py", 0, "not valid Python")], 4)
        lines = lines.splitlines()
        self.assertEqual(lines[0], "a.py:3:5  SAFE  re.search  r'abc'")
        self.assertEqual(lines[1], "b.py:7:1  CAN HANG  re.compile  r'^(a+)+$'")
        self.assertTrue(
            lines[2].startswith("    CAN HANG: exponential backtracking under re.fullmatch"))
        self.assertIn("    site     no method is called on it", lines)
        self.assertIn("c.py  SKIPPED  not valid Python", lines)
        self.assertEqual(lines[-1], "2 regex sites in 4 Python files: 1 safe, 1 can hang; "
                                    "1 skipped (not analysed, see above)")

    def test_json_has_stable_keys(self):
        document = report.scan_to_json("root", self.checked(), [Skipped("c.py", 0, "why")])
        self.assertEqual(set(document), {"schema", "root", "paths", "sites", "skipped"})
        self.assertEqual(set(document["sites"][1]),
                         {"file", "line", "col", "pattern_line", "call", "modes", "uses", "note",
                          "result"})
        self.assertEqual(document["sites"][1]["modes"], list(MODES))
        self.assertEqual(document["skipped"], [{"file": "c.py", "line": 0, "reason": "why"}])


if __name__ == "__main__":
    unittest.main()
