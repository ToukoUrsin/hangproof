"""The README's references must point at things that exist.

The README cites test classes and methods as evidence for its claims, gives
commands to run, and links to files. A renamed test or a moved file would
leave a claim pointing at nothing, so each kind of reference is checked here.
"""
import ast
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
README = (ROOT / "README.md").read_text(encoding="utf-8")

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


def module_exists(name: str) -> bool:
    """True for a module of this checkout or of the standard library (nothing is imported)."""
    relative = Path(*name.split("."))
    candidates = (relative.with_suffix(".py"), relative / "__init__.py", relative / "__main__.py")
    if any((ROOT / candidate).is_file() for candidate in candidates):
        return True
    return name.split(".")[0] in sys.stdlib_module_names


class ReadmeReferencesTest(unittest.TestCase):
    def test_every_cited_test_class_and_method_exists(self):
        missing = sorted(set(_TEST_NAME.findall(README)) - defined_test_names())
        self.assertEqual(missing, [], "README cites tests that do not exist")

    def test_a_test_renamed_after_the_readme_cited_it_is_caught(self):
        # The names the README cited before the engine tests were regrouped.
        stale = "a branch that cannot start (`FuzzFoundTest`, `JudgeRoundOneTest`)"
        self.assertEqual(set(_TEST_NAME.findall(stale)) - defined_test_names(),
                         {"FuzzFoundTest", "JudgeRoundOneTest"})

    def test_every_cited_test_file_exists(self):
        missing = sorted(path for path in set(_TEST_FILE.findall(README))
                         if not (ROOT / path).is_file())
        self.assertEqual(missing, [], "README cites test files that do not exist")

    def test_every_python_m_command_names_an_existing_module(self):
        # A command at the end of a sentence carries the sentence's full stop.
        names = {name.rstrip(".") for name in _MODULE_COMMAND.findall(README)}
        missing = sorted(name for name in names if not module_exists(name))
        self.assertEqual(missing, [], "README runs modules that do not exist")

    def test_every_script_it_runs_exists(self):
        missing = sorted(path for path in set(_SCRIPT_COMMAND.findall(README))
                         if not (ROOT / path).is_file())
        self.assertEqual(missing, [], "README runs scripts that do not exist")

    def test_every_relative_link_points_at_an_existing_file(self):
        targets = {target.split("#")[0] for target in _LINK.findall(README)
                   if "://" not in target and not target.startswith(("#", "mailto:"))}
        missing = sorted(target for target in targets if not (ROOT / target).exists())
        self.assertEqual(missing, [], "README links to files that do not exist")


if __name__ == "__main__":
    unittest.main()
