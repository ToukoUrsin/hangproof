"""The documents' references must point at things that exist.

The README, docs/RESULTS.md and docs/DESIGN.md cite test classes and methods
as evidence for their claims, give commands to run, and link to files and to
sections. A renamed test, a moved file or a renamed heading would leave a
claim pointing at nothing, so each kind of reference is checked here.
"""
import ast
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCUMENTS = (ROOT / "README.md", ROOT / "docs" / "RESULTS.md", ROOT / "docs" / "DESIGN.md")
# Commands and tests/ paths are written from the repository root in every document.
ALL_TEXT = "\n".join(path.read_text(encoding="utf-8") for path in DOCUMENTS)

# `SafeTest`, `test_empty_pattern_is_safe` and `tests/test_scan.py` in backticks.
_TEST_NAME = re.compile(r"`([A-Za-z_]\w*Test|test_\w+)`")
_TEST_FILE = re.compile(r"`(tests/test_\w+\.py)`")
_MODULE_COMMAND = re.compile(r"python3 -m ([A-Za-z_][\w.]*)")
_SCRIPT_COMMAND = re.compile(r"(?:python3|bash) ((?:[\w.-]+/)*[\w.-]+\.(?:py|sh))\b")
# [text](target): a target with a scheme or only a #fragment is not a file here.
_LINK = re.compile(r"\]\(([^)\s]+)\)")


def defined_test_names() -> set[str]:
    """Every class and every test_ function or method defined under tests/."""
    names = set()
    for path in (ROOT / "tests").glob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            is_function = isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            if isinstance(node, ast.ClassDef) or (is_function and node.name.startswith("test_")):
                names.add(node.name)
    return names


def github_slug(heading: str) -> str:
    """The #fragment GitHub gives a Markdown heading."""
    text = re.sub(r"[^\w\- ]", "", heading.strip().lower())
    return text.replace(" ", "-")


def link_problems(document: Path) -> list[str]:
    """Links in document whose file (relative to the document) or #section is missing."""
    problems = []
    for target in _LINK.findall(document.read_text(encoding="utf-8")):
        if "://" in target or target.startswith("mailto:"):
            continue
        path_part, _, fragment = target.partition("#")
        linked = (document.parent / path_part).resolve() if path_part else document
        if not linked.exists():
            problems.append(f"{document.name}: {target}")
        elif fragment and linked.suffix == ".md":
            headings = re.findall(r"^#+ (.+)$", linked.read_text(encoding="utf-8"), re.MULTILINE)
            if fragment not in {github_slug(heading) for heading in headings}:
                problems.append(f"{document.name}: {target} (no such section)")
    return problems


def module_exists(name: str) -> bool:
    """True for a module of this checkout or of the standard library (nothing is imported)."""
    relative = Path(*name.split("."))
    candidates = (relative.with_suffix(".py"), relative / "__init__.py", relative / "__main__.py")
    if any((ROOT / candidate).is_file() for candidate in candidates):
        return True
    return name.split(".")[0] in sys.stdlib_module_names


class ReadmeReferencesTest(unittest.TestCase):
    def test_every_cited_test_class_and_method_exists(self):
        missing = sorted(set(_TEST_NAME.findall(ALL_TEXT)) - defined_test_names())
        self.assertEqual(missing, [], "the documents cite tests that do not exist")

    def test_a_test_renamed_after_the_readme_cited_it_is_caught(self):
        # The names the README cited before the engine tests were regrouped.
        stale = "a branch that cannot start (`FuzzFoundTest`, `JudgeRoundOneTest`)"
        self.assertEqual(set(_TEST_NAME.findall(stale)) - defined_test_names(),
                         {"FuzzFoundTest", "JudgeRoundOneTest"})

    def test_every_cited_test_file_exists(self):
        missing = sorted(path for path in set(_TEST_FILE.findall(ALL_TEXT))
                         if not (ROOT / path).is_file())
        self.assertEqual(missing, [], "the documents cite test files that do not exist")

    def test_every_python_m_command_names_an_existing_module(self):
        # A command at the end of a sentence carries the sentence's full stop.
        names = {name.rstrip(".") for name in _MODULE_COMMAND.findall(ALL_TEXT)}
        missing = sorted(name for name in names if not module_exists(name))
        self.assertEqual(missing, [], "the documents run modules that do not exist")

    def test_every_script_it_runs_exists(self):
        missing = sorted(path for path in set(_SCRIPT_COMMAND.findall(ALL_TEXT))
                         if not (ROOT / path).is_file())
        self.assertEqual(missing, [], "the documents run scripts that do not exist")

    def test_every_relative_link_points_at_an_existing_file_and_section(self):
        problems = [problem for document in DOCUMENTS for problem in link_problems(document)]
        self.assertEqual(problems, [], "links to files or sections that do not exist")

    def test_a_link_to_a_missing_section_is_caught(self):
        self.assertEqual(github_slug("Fix a codebase: `scan --diff`"), "fix-a-codebase-scan---diff")
        self.assertNotIn(github_slug("How AI tools were used"), {"how-it-works"})


if __name__ == "__main__":
    unittest.main()
