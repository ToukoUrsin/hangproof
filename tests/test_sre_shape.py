"""Tests for hangproof.sre_shape: the import-time check of CPython's private re internals.

The check must pass on every Python the suite runs on, and on any other
shape it must name what differs and the Python version, so that an upgrade
that changes re._parser fails loudly instead of misleading the analysis.
"""
import platform
import types
import unittest
from re import _casefix, _parser
from re import _constants as constants
from unittest import mock

from hangproof import sre_shape
from hangproof.sre_shape import UnsupportedPython, check_re_internals, shape_problems


def _constants_without(name):
    kept = {key: value for key, value in vars(constants).items() if key != name}
    return types.SimpleNamespace(**kept)


class _ParserWithTupleChanged:
    """re._parser, except that every group's argument loses its last field."""

    @staticmethod
    def parse(pattern, flags):
        tree = _parser.parse(pattern, flags)
        tree.data = [(op, av[:3]) if op is constants.SUBPATTERN else (op, av) for op, av in tree]
        return tree


class ShapeTest(unittest.TestCase):
    def test_this_python_has_the_shape_hangproof_reads(self):
        self.assertEqual(shape_problems(_parser, constants, _casefix), [])
        check_re_internals()

    def test_a_missing_constant_is_named(self):
        problems = shape_problems(_parser, _constants_without("ATOMIC_GROUP"), _casefix)
        self.assertEqual(problems, ["re._constants lacks ATOMIC_GROUP"])

    def test_a_changed_node_layout_is_named(self):
        problems = shape_problems(_ParserWithTupleChanged, constants, _casefix)
        self.assertEqual(len(problems), 1)
        self.assertIn("SUBPATTERN's argument", problems[0])

    def test_a_parser_that_fails_is_reported_not_raised(self):
        broken = types.SimpleNamespace(parse=mock.Mock(side_effect=TypeError("new signature")))
        problems = shape_problems(broken, constants, _casefix)
        self.assertIn("TypeError: new signature", problems[0])

    def test_the_import_error_names_the_python_version_and_the_problem(self):
        with mock.patch.object(sre_shape, "shape_problems", return_value=["re._parser changed"]):
            with self.assertRaises(UnsupportedPython) as raised:
                check_re_internals()
        message = str(raised.exception)
        self.assertIn(f"Python {platform.python_version()}", message)
        self.assertIn("re._parser changed", message)
        self.assertIsInstance(raised.exception, ImportError)


if __name__ == "__main__":
    unittest.main()
