"""Tests for tests/quick.py, the quick tier, so that it cannot rot unnoticed.

A SLOW entry that no longer names a test (renamed or deleted) would let a
slow test slip into the quick tier; a test module with every test in SLOW
would leave that module's behaviour out of the quick tier entirely.
"""
import unittest

from tests.quick import ROOT, SLOW, TESTS_DIR, is_slow, quick_tests, short_id


def _every_test():
    suite = unittest.TestLoader().discover(str(TESTS_DIR), top_level_dir=str(ROOT))
    stack, found = [suite], []
    while stack:
        item = stack.pop()
        if isinstance(item, unittest.TestSuite):
            stack.extend(item)
        else:
            found.append(item)
    return found


class QuickTierTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.every = {short_id(test) for test in _every_test()}
        cls.quick = {short_id(test) for test in quick_tests()}

    def test_every_slow_entry_still_names_a_test_or_a_class_of_tests(self):
        classes = {test_id.rpartition(".")[0] for test_id in self.every}
        self.assertEqual(sorted(SLOW - self.every - classes), [])

    def test_the_quick_tier_is_the_full_suite_without_the_slow_tests(self):
        self.assertEqual(self.quick, {test_id for test_id in self.every if not is_slow(test_id)})

    def test_every_test_module_keeps_tests_in_the_quick_tier(self):
        modules = {test_id.split(".")[0] for test_id in self.every}
        quick_modules = {test_id.split(".")[0] for test_id in self.quick}
        self.assertEqual(sorted(modules - quick_modules), [])


if __name__ == "__main__":
    unittest.main()
