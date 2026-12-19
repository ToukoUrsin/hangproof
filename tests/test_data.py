"""Schema checks for the datasets: every claim the bench makes rests on these fields being right.

data/regexes.json is the development set (bench and tool may be tuned on it); data/heldout.json
is the held-out set, written separately in its own schema and only ever run, never tuned on.
"""
import json
import re
import unittest
from pathlib import Path

DATA = Path(__file__).resolve().parent.parent / "data"
DEV_PATH = DATA / "regexes.json"
HELDOUT_PATH = DATA / "heldout.json"
NUMBERS_PATH = DATA.parent / "bench" / "numbers.json"
METHOD_PATH = DATA.parent / "bench" / "METHOD.md"

REQUIRED = {"id", "label", "label_source", "pattern", "flags", "mode", "mode_evidence", "lang",
            "package", "advisory_url", "ref", "source_url", "literal", "compiles"}
OPTIONAL = {"pattern_original", "translation", "bytes", "note"}
LABEL_SOURCES = {"vulnerable": {"advisory"}, "safe": {"advisory-fix", "project-source"}}
MODES = {"search", "match", "fullmatch"}
LANGS = {"python", "js", "other"}
FLAG_BITS = {"i": re.IGNORECASE, "m": re.MULTILINE, "s": re.DOTALL, "x": re.VERBOSE, "a": re.ASCII}
SLUG = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
GHSA_URL = re.compile(r"https://github\.com/advisories/GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}")
# A commit, or a file at a 40-hex commit or a version tag: text that cannot change under the URL.
PINNED_GITHUB = re.compile(
    r"https://github\.com/[\w.-]+/[\w.-]+/(?:commit/[0-9a-f]{40}"
    r"|blob/(?:[0-9a-f]{40}|v?\d[\w.-]*)/\S+)")
HELDOUT_KEYS = {"id", "regex", "label", "source_url", "ref", "language", "note"}


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def ghsa_ids(text):
    return set(re.findall(r"GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}", text or ""))


def compiles(pattern, letters):
    bits = 0
    for letter in letters:
        bits |= FLAG_BITS[letter]
    try:
        re.compile(pattern, bits)
    except re.error:
        return False
    return True


class DevSetSchemaTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = load(DEV_PATH)

    def each(self):
        for row in self.rows:
            with self.subTest(id=row.get("id")):
                yield row

    def test_has_at_least_200_regexes(self):
        self.assertGreaterEqual(len(self.rows), 200)

    def test_has_both_labels_and_python_sources(self):
        labels = {row["label"] for row in self.rows}
        self.assertEqual(labels, {"vulnerable", "safe"})
        self.assertTrue(any(row["lang"] == "python" for row in self.rows))

    def test_every_row_has_exactly_the_documented_keys(self):
        for row in self.each():
            self.assertLessEqual(REQUIRED, set(row), "missing keys")
            self.assertLessEqual(set(row), REQUIRED | OPTIONAL, "undocumented keys")

    def test_ids_are_unique_slugs(self):
        ids = [row["id"] for row in self.rows]
        self.assertEqual(len(ids), len(set(ids)))
        for row in self.each():
            self.assertIsNotNone(SLUG.fullmatch(row["id"]))

    def test_label_source_fits_the_label(self):
        for row in self.each():
            self.assertIn(row["label_source"], LABEL_SOURCES[row["label"]])

    def test_call_mode_is_a_re_method_with_evidence(self):
        for row in self.each():
            self.assertIn(row["mode"], MODES)
            self.assertTrue(row["mode_evidence"].strip())

    def test_flags_are_python_flag_letters_without_repeats(self):
        for row in self.each():
            self.assertLessEqual(set(row["flags"]), set(FLAG_BITS))
            self.assertEqual(len(row["flags"]), len(set(row["flags"])))

    def test_language_and_package_are_named(self):
        for row in self.each():
            self.assertIn(row["lang"], LANGS)
            self.assertRegex(row["package"], r"^[a-z]+:\S+$")

    def test_advisory_rows_link_their_advisory(self):
        for row in self.each():
            if row["label_source"] == "project-source":
                self.assertIsNone(row["advisory_url"])
            else:
                self.assertTrue(row["advisory_url"].startswith("https://"))
                if "GHSA-" in row["advisory_url"]:
                    self.assertRegex(row["advisory_url"], GHSA_URL)

    def test_github_sources_are_pinned_to_a_commit_or_tag(self):
        for row in self.each():
            if row["source_url"].startswith("https://github.com/"):
                self.assertRegex(row["source_url"], PINNED_GITHUB)
            else:
                self.assertTrue(row["source_url"].startswith("https://"))

    def test_literal_lists_the_source_text(self):
        for row in self.each():
            self.assertIsInstance(row["literal"], list)
            self.assertTrue(row["literal"])
            self.assertTrue(all(isinstance(part, str) and part for part in row["literal"]))

    def test_translation_is_documented_both_ways(self):
        for row in self.each():
            self.assertEqual("pattern_original" in row, "translation" in row)
            if "pattern_original" in row:
                self.assertNotEqual(row["pattern_original"], row["pattern"])

    def test_compiles_field_matches_this_pythons_re(self):
        for row in self.each():
            self.assertEqual(row["compiles"], compiles(row["pattern"], row["flags"]))

    def test_no_regex_is_listed_twice(self):
        seen = [(row["pattern"], row["flags"], row["mode"]) for row in self.rows]
        self.assertEqual(len(seen), len(set(seen)))

    def test_fix_rows_are_named_for_their_advisory(self):
        for row in self.each():
            self.assertEqual(row["id"].endswith("-fixed"), row["label_source"] == "advisory-fix")


class HeldOutSchemaTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not HELDOUT_PATH.exists():
            raise unittest.SkipTest("data/heldout.json not present")
        cls.rows = load(HELDOUT_PATH)

    def test_rows_have_the_held_out_schema(self):
        for row in self.rows:
            with self.subTest(id=row.get("id")):
                self.assertEqual(set(row), HELDOUT_KEYS)
                self.assertIn(row["label"], LABEL_SOURCES)
                self.assertTrue(row["regex"])

    def test_ids_are_unique(self):
        ids = [row["id"] for row in self.rows]
        self.assertEqual(len(ids), len(set(ids)))


class PublicNumbersTest(unittest.TestCase):
    """Responsible disclosure: the committed results never name a regex that is not a published
    vulnerability but measurably hangs (it may be an unreported problem in a current release)."""

    @classmethod
    def setUpClass(cls):
        if not NUMBERS_PATH.exists():
            raise unittest.SkipTest("bench/numbers.json not present")
        cls.text = NUMBERS_PATH.read_text(encoding="utf-8")
        cls.numbers = json.loads(cls.text)
        rows = load(DEV_PATH) + (load(HELDOUT_PATH) if HELDOUT_PATH.exists() else [])
        published = {row["id"] for row in cls.numbers["regexes"]}
        cls.labels = {row["id"]: row["label"] for row in rows}
        cls.withheld = set(cls.labels) - published

    def test_no_listed_row_is_a_safe_regex_that_hangs(self):
        for row in self.numbers["regexes"]:
            with self.subTest(id=row["id"]):
                self.assertFalse(row["label"] == "safe" and row.get("measured", {}).get("hangs"))

    def test_only_safe_rows_are_withheld_and_all_are_counted(self):
        self.assertEqual({self.labels[i] for i in self.withheld} - {"safe"}, set())
        self.assertEqual(len(self.withheld), self.numbers["redacted"]["rows"])

    def test_patch_study_names_no_patch_that_still_hangs(self):
        study_path = NUMBERS_PATH.with_name("patch_vs_fix.json")
        if not study_path.exists():
            self.skipTest("bench/patch_vs_fix.json not present")
        for case in json.loads(study_path.read_text(encoding="utf-8"))["cases"]:
            with self.subTest(id=case["id"]):
                self.assertNotIn(case["id"] + "-fixed", self.withheld)
                self.assertFalse(case.get("patch_hangs"))

    def test_withheld_ids_appear_nowhere_in_the_public_files(self):
        method = METHOD_PATH.read_text(encoding="utf-8")
        for row_id in self.withheld:
            with self.subTest(id=row_id):
                self.assertNotIn(f'"{row_id}"', self.text)
                self.assertNotIn(f'/{row_id}"', self.text)
                self.assertIsNone(re.search(rf"(?<![\w-]){re.escape(row_id)}(?![\w-])", method))


class DisjointSetsTest(unittest.TestCase):
    """Nothing in the held-out set may also be in the development set: not a regex, not an id,
    not an advisory (two regexes fixed by one advisory would leak the fix pattern)."""

    @classmethod
    def setUpClass(cls):
        if not HELDOUT_PATH.exists():
            raise unittest.SkipTest("data/heldout.json not present")
        cls.dev, cls.heldout = load(DEV_PATH), load(HELDOUT_PATH)

    def test_no_shared_regex(self):
        dev = {row["pattern"] for row in self.dev} | {row.get("pattern_original") for row in self.dev}
        self.assertFalse(dev & {row["regex"] for row in self.heldout})

    def test_no_shared_id(self):
        self.assertFalse({row["id"] for row in self.dev} & {row["id"] for row in self.heldout})

    def test_no_shared_advisory(self):
        dev = set().union(*(ghsa_ids(row["ref"]) | ghsa_ids(row["advisory_url"]) for row in self.dev))
        heldout = set().union(*(ghsa_ids(row["ref"]) for row in self.heldout))
        self.assertFalse(dev & heldout)


if __name__ == "__main__":
    unittest.main()
