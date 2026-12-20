"""Schema checks for the datasets: every claim the bench makes rests on these fields being right.

data/regexes.json is the development set (bench and tool may be tuned on it); data/heldout.json
is the held-out set, written separately in its own schema and only ever run, never tuned on.
"""
import json
import re
import unittest
import warnings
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
        # Some dataset regexes are what CPython warns may change meaning one day
        # ("Possible nested set"); the row records how they compile today.
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", FutureWarning)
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
    """Responsible disclosure: the committed results never let a reader tell which regexes that
    are not published vulnerabilities measurably hang (each may be an unreported problem in a
    current release), neither by name nor by elimination against the public datasets."""

    @classmethod
    def setUpClass(cls):
        if not NUMBERS_PATH.exists():
            raise unittest.SkipTest("bench/numbers.json not present")
        cls.text = NUMBERS_PATH.read_text(encoding="utf-8")
        cls.numbers = json.loads(cls.text)
        rows = load(DEV_PATH) + (load(HELDOUT_PATH) if HELDOUT_PATH.exists() else [])
        cls.safe_ids = {row["id"] for row in rows if row["label"] == "safe"}
        cls.listed = {row["id"] for row in cls.numbers["regexes"]}
        cls.method = METHOD_PATH.read_text(encoding="utf-8")

    def test_no_safe_row_is_listed_so_none_can_be_found_by_elimination(self):
        self.assertFalse(self.listed & self.safe_ids)
        self.assertEqual(self.numbers["redacted"]["rows"], len(self.safe_ids))

    def test_every_published_vulnerable_row_is_listed(self):
        vulnerable = {row["id"] for row in load(DEV_PATH) if row["label"] == "vulnerable"}
        self.assertLessEqual(vulnerable, self.listed)

    def test_safe_ids_appear_nowhere_in_the_public_results(self):
        for row_id in self.safe_ids:
            with self.subTest(id=row_id):
                self.assertNotIn(f'"{row_id}"', self.text)
                self.assertNotIn(f'/{row_id}"', self.text)
                self.assertIsNone(re.search(rf"(?<![\w-]){re.escape(row_id)}(?![\w-])", self.method))

    def test_python_only_study_names_no_safe_row(self):
        study_path = NUMBERS_PATH.with_name("python_only.json")
        if not study_path.exists():
            self.skipTest("bench/python_only.json not present")
        text = study_path.read_text(encoding="utf-8")
        for row_id in self.safe_ids:
            with self.subTest(id=row_id):
                self.assertNotIn(f'"{row_id}"', text)

    def test_patch_study_lists_every_case_and_says_nothing_about_patches_that_hang(self):
        study_path = NUMBERS_PATH.with_name("patch_vs_fix.json")
        if not study_path.exists():
            self.skipTest("bench/patch_vs_fix.json not present")
        study = json.loads(study_path.read_text(encoding="utf-8"))
        scan = json.loads(NUMBERS_PATH.with_name("scan_known.json").read_text(encoding="utf-8"))
        dev_ids = {row["id"] for row in load(DEV_PATH)}
        with_patch = {case["id"] for case in scan["cases"] if case["id"] + "-fixed" in dev_ids}
        self.assertEqual({case["id"] for case in study["cases"]}, with_patch)
        for case in study["cases"]:
            self.assertNotIn("patch_hangs", case)
            self.assertNotIn("on_attack", case["published_patch"])
        self.assertFalse([key for key in study["summary"] if key.startswith("patch_fast")
                          or key == "original_attack_measured"])
        forbidden = {"still", "hang", "hangs", "hanging"}
        self.assertFalse([key for key in study["summary"] if forbidden & set(key.split("_"))])
        self.assertIsNone(re.search(r"patches? (that |which )?(can )?(itself |themselves )?still", self.method))


class HeldOutNotInCodeTest(unittest.TestCase):
    """No held-out regex or id appears in the tool's source or in its tests. This is the part of
    "nothing was tuned on the held-out set" that the repository itself can prove."""

    MIN_REGEX_CHARS = 12   # shorter regexes (e.g. \s*[;,]\s*) also occur for unrelated reasons

    def test_no_held_out_regex_or_id_in_hangproof_or_tests(self):
        if not HELDOUT_PATH.exists():
            self.skipTest("data/heldout.json not present")
        root = DATA.parent
        sources = {path: path.read_text(encoding="utf-8", errors="replace")
                   for folder in ("hangproof", "tests") for path in (root / folder).rglob("*.py")
                   if path.name != "test_data.py"}
        for row in load(HELDOUT_PATH):
            needles = [row["id"]] + ([row["regex"]] if len(row["regex"]) >= self.MIN_REGEX_CHARS else [])
            for needle in needles:
                with self.subTest(id=row["id"], needle=needle[:40]):
                    self.assertFalse([str(p) for p, text in sources.items() if needle in text])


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
