"""Unit tests for the scanner's input and validation helpers."""

import unittest

from kns_scanner import validate_port_range


class PortRangeValidationTests(unittest.TestCase):
    """Verify that invalid scan ranges are rejected before network activity."""

    def test_valid_range(self):
        self.assertEqual(validate_port_range(1, 1024), (1, 1024))

    def test_rejects_port_below_one(self):
        with self.assertRaises(ValueError):
            validate_port_range(0, 1024)

    def test_rejects_port_above_65535(self):
        with self.assertRaises(ValueError):
            validate_port_range(1, 65536)

    def test_rejects_reversed_range(self):
        with self.assertRaises(ValueError):
            validate_port_range(1024, 1)


if __name__ == "__main__":
    unittest.main()
