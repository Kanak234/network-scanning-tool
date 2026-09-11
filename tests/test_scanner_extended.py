"""Comprehensive, real-socket unit and integration tests for Kanak Network Security Scanner.

All socket tests run against ephemeral local loopback (127.0.0.1) servers with
zero synthetic mocks, guaranteeing true end-to-end socket lifecycle and banner handling.
"""

from __future__ import annotations

import io
import json
import socket
import sys
import threading
import time
import unittest

from kns_scanner import (
    MAX_ALLOWED_WORKERS,
    __version__,
    build_parser,
    main,
    parse_port_range,
    scan_port,
    scan_target,
    validate_port_range,
    validate_target,
)


class RealSocketServer:
    """Helper ephemeral TCP server running on localhost."""

    def __init__(self, banner: bytes | None = None, delay: float = 0.0):
        self.banner = banner
        self.delay = delay
        self.server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server_sock.bind(("127.0.0.1", 0))
        self.port = self.server_sock.getsockname()[1]
        self.running = True
        self.thread = threading.Thread(target=self._run, daemon=True)

    def start(self):
        self.server_sock.listen(5)
        self.thread.start()

    def _run(self):
        self.server_sock.settimeout(0.5)
        while self.running:
            try:
                conn, _ = self.server_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break

            try:
                if self.delay > 0:
                    time.sleep(self.delay)
                if self.banner:
                    conn.sendall(self.banner)
            finally:
                conn.close()

    def stop(self):
        self.running = False
        try:
            self.server_sock.close()
        except OSError:
            pass
        self.thread.join(timeout=1.0)


class ValidationUnitTests(unittest.TestCase):
    """Tests for input parsing and bounds validation."""

    def test_version_string(self):
        self.assertEqual(__version__, "0.2.0")

    def test_validate_target_valid_ipv4(self):
        target, ip = validate_target("127.0.0.1")
        self.assertEqual(target, "127.0.0.1")
        self.assertEqual(ip, "127.0.0.1")

    def test_validate_target_valid_hostname(self):
        target, ip = validate_target("localhost")
        self.assertEqual(target, "localhost")
        self.assertEqual(ip, "127.0.0.1")

    def test_validate_target_empty(self):
        with self.assertRaises(ValueError) as ctx:
            validate_target("   ")
        self.assertIn("cannot be empty", str(ctx.exception))

    def test_validate_target_malformed_chars(self):
        with self.assertRaises(ValueError) as ctx:
            validate_target("target; rm -rf /")
        self.assertIn("Invalid target format", str(ctx.exception))

    def test_validate_target_unresolvable(self):
        with self.assertRaises(ValueError) as ctx:
            validate_target("unresolvable.invalid.local.domain.test")
        self.assertIn("Could not resolve", str(ctx.exception))

    def test_parse_port_range_single(self):
        start, end = parse_port_range("80")
        self.assertEqual((start, end), (80, 80))

    def test_parse_port_range_hyphen(self):
        start, end = parse_port_range("22-80")
        self.assertEqual((start, end), (22, 80))

    def test_parse_port_range_colon(self):
        start, end = parse_port_range("443:8080")
        self.assertEqual((start, end), (443, 8080))

    def test_parse_port_range_invalid_syntax(self):
        with self.assertRaises(ValueError):
            parse_port_range("invalid-port")

    def test_parse_port_range_invalid_single(self):
        with self.assertRaises(ValueError):
            parse_port_range("not_a_number")

    def test_parse_port_range_empty(self):
        with self.assertRaises(ValueError):
            parse_port_range("   ")

    def test_validate_port_range_types(self):
        with self.assertRaises(ValueError):
            validate_port_range("80", 100)  # type: ignore

    def test_validate_port_range_bounds(self):
        with self.assertRaises(ValueError):
            validate_port_range(0, 100)
        with self.assertRaises(ValueError):
            validate_port_range(1, 70000)
        with self.assertRaises(ValueError):
            validate_port_range(100, 50)


class RealSocketScanTests(unittest.TestCase):
    """End-to-end socket scanning tests against real local servers."""

    def test_scan_port_with_banner(self):
        srv = RealSocketServer(banner=b"KNS-SERVICE-V1 ready\r\n")
        srv.start()
        try:
            result = scan_port("127.0.0.1", srv.port, timeout=1.0)
            self.assertIsNotNone(result)
            port, banner = result  # type: ignore
            self.assertEqual(port, srv.port)
            self.assertEqual(banner, "KNS-SERVICE-V1 ready")
        finally:
            srv.stop()

    def test_scan_port_without_banner(self):
        srv = RealSocketServer(banner=None)
        srv.start()
        try:
            result = scan_port("127.0.0.1", srv.port, timeout=1.0)
            self.assertIsNotNone(result)
            port, banner = result  # type: ignore
            self.assertEqual(port, srv.port)
            self.assertEqual(banner, "No banner")
        finally:
            srv.stop()

    def test_scan_port_closed(self):
        # Find an unused port by binding and immediately closing
        temp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        temp.bind(("127.0.0.1", 0))
        closed_port = temp.getsockname()[1]
        temp.close()

        result = scan_port("127.0.0.1", closed_port, timeout=0.2)
        self.assertIsNone(result)

    def test_scan_port_invalid_timeout(self):
        with self.assertRaises(ValueError):
            scan_port("127.0.0.1", 80, timeout=0.0)

    def test_scan_target_real_port_discovery(self):
        srv = RealSocketServer(banner=b"ECHO-DAEMON 1.0\r\n")
        srv.start()
        try:
            # Scan a narrow 3-port range centered on the server port
            p = srv.port
            results = scan_target(
                "127.0.0.1",
                start_port=p,
                end_port=p,
                max_workers=2,
                timeout=0.5,
            )
            self.assertEqual(len(results), 1)
            self.assertEqual(results[0], (p, "ECHO-DAEMON 1.0"))
        finally:
            srv.stop()

    def test_scan_target_worker_bounds(self):
        with self.assertRaises(ValueError):
            scan_target("127.0.0.1", 1, 10, max_workers=0)
        with self.assertRaises(ValueError):
            scan_target("127.0.0.1", 1, 10, max_workers=MAX_ALLOWED_WORKERS + 1)
        with self.assertRaises(ValueError):
            scan_target("127.0.0.1", 1, 10, timeout=-1.0)


class CommandLineInterfaceTests(unittest.TestCase):
    """Tests for CLI options, JSON output, and execution error paths."""

    def test_parser_construction(self):
        parser = build_parser()
        args = parser.parse_args(["-t", "127.0.0.1", "-p", "80-90", "-w", "16", "--timeout", "0.5", "--json"])
        self.assertEqual(args.target, "127.0.0.1")
        self.assertEqual(args.ports, "80-90")
        self.assertEqual(args.max_workers, 16)
        self.assertEqual(args.timeout, 0.5)
        self.assertTrue(args.json_output)

    def test_main_cli_json_output(self):
        srv = RealSocketServer(banner=b"AUTH-API-ACTIVE\r\n")
        srv.start()
        try:
            p = srv.port
            stdout_buf = io.StringIO()
            stderr_buf = io.StringIO()
            old_stdout, old_stderr = sys.stdout, sys.stderr
            sys.stdout, sys.stderr = stdout_buf, stderr_buf
            try:
                code = main(["-t", "127.0.0.1", "-p", str(p), "--json"])
            finally:
                sys.stdout, sys.stderr = old_stdout, old_stderr

            self.assertEqual(code, 0)
            data = json.loads(stdout_buf.getvalue())
            self.assertEqual(data["target"], "127.0.0.1")
            self.assertEqual(data["ip"], "127.0.0.1")
            self.assertEqual(data["total_open"], 1)
            self.assertEqual(data["open_ports"][0]["port"], p)
            self.assertEqual(data["open_ports"][0]["service"], "AUTH-API-ACTIVE")
        finally:
            srv.stop()

    def test_main_cli_text_output(self):
        srv = RealSocketServer(banner=b"PLAIN-BANNER\r\n")
        srv.start()
        try:
            p = srv.port
            stdout_buf = io.StringIO()
            old_stdout = sys.stdout
            sys.stdout = stdout_buf
            try:
                code = main(["-t", "127.0.0.1", "-s", str(p), "-e", str(p), "-w", "1"])
            finally:
                sys.stdout = old_stdout

            self.assertEqual(code, 0)
            output = stdout_buf.getvalue()
            self.assertIn(f"Port {p:5d} OPEN | Service: PLAIN-BANNER", output)
            self.assertIn("Open ports found: 1", output)
        finally:
            srv.stop()

    def test_main_invalid_target(self):
        stderr_buf = io.StringIO()
        old_stderr = sys.stderr
        sys.stderr = stderr_buf
        try:
            code = main(["-t", "invalid;syntax"])
        finally:
            sys.stderr = old_stderr

        self.assertEqual(code, 1)
        self.assertIn("Target error", stderr_buf.getvalue())

    def test_main_invalid_port_range(self):
        stderr_buf = io.StringIO()
        old_stderr = sys.stderr
        sys.stderr = stderr_buf
        try:
            code = main(["-t", "127.0.0.1", "-p", "500-100"])
        finally:
            sys.stderr = old_stderr

        self.assertEqual(code, 1)
        self.assertIn("Port range error", stderr_buf.getvalue())

    def test_main_interactive_fallback(self):
        old_stdin = sys.stdin
        sys.stdin = io.StringIO("127.0.0.1\n")
        stdout_buf = io.StringIO()
        old_stdout = sys.stdout
        sys.stdout = stdout_buf
        try:
            code = main([])
        finally:
            sys.stdin = old_stdin
            sys.stdout = old_stdout

        self.assertEqual(code, 0)
        self.assertIn("Scanning Target: 127.0.0.1", stdout_buf.getvalue())

    def test_main_interactive_eof(self):
        old_stdin = sys.stdin
        sys.stdin = io.StringIO("")  # immediate EOF
        stdout_buf = io.StringIO()
        old_stdout = sys.stdout
        sys.stdout = stdout_buf
        try:
            code = main([])
        finally:
            sys.stdin = old_stdin
            sys.stdout = old_stdout

        self.assertEqual(code, 1)
        self.assertIn("Scan aborted by user", stdout_buf.getvalue())

    def test_main_interactive_empty(self):
        old_stdin = sys.stdin
        sys.stdin = io.StringIO("\n")  # user enters empty line
        stderr_buf = io.StringIO()
        old_stderr = sys.stderr
        sys.stderr = stderr_buf
        try:
            code = main([])
        finally:
            sys.stdin = old_stdin
            sys.stderr = old_stderr

        self.assertEqual(code, 1)
        self.assertIn("Invalid target", stderr_buf.getvalue())

    def test_main_configuration_error(self):
        stderr_buf = io.StringIO()
        old_stderr = sys.stderr
        sys.stderr = stderr_buf
        try:
            code = main(["-t", "127.0.0.1", "-w", str(MAX_ALLOWED_WORKERS + 10)])
        finally:
            sys.stderr = old_stderr

        self.assertEqual(code, 1)
        self.assertIn("Configuration error", stderr_buf.getvalue())


if __name__ == "__main__":
    unittest.main()
