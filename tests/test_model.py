import unittest

from hangproof.model import Pump


class PumpTest(unittest.TestCase):
    def test_attack_string_is_prefix_pumps_suffix(self):
        p = Pump("exponential", None, "x", "ab", "!", "group 1")
        self.assertEqual(p.attack(3), "xababab!")


if __name__ == "__main__":
    unittest.main()
