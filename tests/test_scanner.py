"""Unit tests for the non-interactive scanner API.

These tests validate input boundaries and deterministic behavior without making
network requests. Keeping the tests network-free means CI can run safely on
ordinary runners and never scans an unintended external host.
"""

import unittest
from unittest.mock import patch

from kns_scanner import scan_target, validate_port_range


class ScannerValidationTests(unittest.TestCase):
    def test_valid_range_is_returned_unchanged(self):
        self.assertEqual(validate_port_range(1, 1024), (1, 1024))

    def test_rejects_port_below_one(self):
        with self.assertRaises(ValueError):
            validate_port_range(0, 1024)

    def test_rejects_port_above_maximum(self):
        with self.assertRaises(ValueError):
            validate_port_range(1, 65536)

    def test_rejects_reversed_range(self):
        with self.assertRaises(ValueError):
            validate_port_range(1024, 1)

    def test_rejects_zero_workers(self):
        with self.assertRaises(ValueError):
            scan_target("127.0.0.1", max_workers=0)

    @patch("kns_scanner.scan_port", return_value=None)
    def test_scan_target_returns_empty_when_no_ports_are_open(self, mocked_scan_port):
        result = scan_target("127.0.0.1", 1, 3, max_workers=2)
        self.assertEqual(result, [])
        self.assertEqual(mocked_scan_port.call_count, 3)


if __name__ == "__main__":
    unittest.main()
