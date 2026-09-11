"""Small, authorization-only TCP port scanner using the Python standard library.

The scanner keeps the original interactive workflow while adding bounded
concurrency, explicit input validation, flexible CLI options, and reliable
socket cleanup. It is intended for users who need a simple diagnostic scanner
for systems they own or are explicitly authorized to test; it does not attempt
stealth scanning, service exploitation, credential attacks, or vulnerability
assessment.
"""

from __future__ import annotations

import argparse
import json
import re
import socket
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone

__version__ = "0.2.0"

DEFAULT_START_PORT = 1
DEFAULT_END_PORT = 1024
DEFAULT_TIMEOUT_SECONDS = 1.0
DEFAULT_MAX_WORKERS = 64
MAX_ALLOWED_WORKERS = 512

# Simple domain / IPv4 format sanity check to reject command injection or absurd strings early
_HOSTNAME_RE = re.compile(r"^[a-zA-Z0-9.-]{1,255}$")


def validate_target(target: str) -> tuple[str, str]:
    """Validate a target hostname or IP and resolve it to an IPv4 address.

    Returns:
        tuple[str, str]: (original_sanitized_target, resolved_ip_address)

    Raises:
        ValueError: If target is empty, malformed, or unresolvable.
    """
    clean_target = target.strip()
    if not clean_target:
        raise ValueError("Target hostname or IP address cannot be empty.")

    if not _HOSTNAME_RE.match(clean_target):
        raise ValueError("Invalid target format: contains invalid characters or exceeds 255 characters.")

    try:
        resolved_ip = socket.gethostbyname(clean_target)
    except socket.gaierror as exc:
        raise ValueError(f"Could not resolve target '{clean_target}': {exc}") from exc

    return clean_target, resolved_ip


def validate_port_range(start_port: int, end_port: int) -> tuple[int, int]:
    """Validate a TCP port range before any network connections are attempted.

    Returns:
        tuple[int, int]: Validated (start_port, end_port)

    Raises:
        ValueError: If ports are outside 1..65535 or start_port > end_port.
    """
    if not isinstance(start_port, int) or not isinstance(end_port, int):
        raise ValueError("Ports must be integer values.")
    if not 1 <= start_port <= 65535:
        raise ValueError(f"Start port must be between 1 and 65535 (got {start_port}).")
    if not 1 <= end_port <= 65535:
        raise ValueError(f"End port must be between 1 and 65535 (got {end_port}).")
    if start_port > end_port:
        raise ValueError(f"Start port ({start_port}) cannot be greater than end port ({end_port}).")
    return start_port, end_port


def parse_port_range(port_spec: str) -> tuple[int, int]:
    """Parse a single port ('80') or port range ('20-100' or '20:100') into (start, end)."""
    spec = port_spec.strip()
    if not spec:
        raise ValueError("Port specification cannot be empty.")

    separator = "-" if "-" in spec else (":" if ":" in spec else None)
    if separator:
        parts = spec.split(separator, 1)
        try:
            start = int(parts[0].strip())
            end = int(parts[1].strip())
        except ValueError as exc:
            raise ValueError(f"Invalid port range syntax '{port_spec}': expected numbers.") from exc
    else:
        try:
            val = int(spec)
            start = val
            end = val
        except ValueError as exc:
            raise ValueError(f"Invalid port number '{port_spec}': expected an integer.") from exc

    return validate_port_range(start, end)


def scan_port(target_ip: str, port: int, timeout: float = DEFAULT_TIMEOUT_SECONDS) -> tuple[int, str] | None:
    """Probe one TCP port and return its number and banner when it is open.

    Context-managed sockets guarantee descriptor cleanup even if network calls
    fail or time out, preventing resource leaks during large scans.
    """
    if timeout <= 0:
        raise ValueError("Timeout must be a positive number.")

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            if sock.connect_ex((target_ip, port)) != 0:
                return None
            try:
                banner = sock.recv(1024).decode(errors="replace").strip()
            except (socket.timeout, OSError):
                banner = "No banner"
            return port, banner or "No banner"
    except OSError:
        return None


def scan_target(
    target_ip: str,
    start_port: int = DEFAULT_START_PORT,
    end_port: int = DEFAULT_END_PORT,
    max_workers: int = DEFAULT_MAX_WORKERS,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> list[tuple[int, str]]:
    """Scan a validated range with bounded concurrency and return open ports.

    A bounded worker pool avoids unbounded thread creation, keeping system
    thread and file descriptor usage strictly bounded.
    """
    validate_port_range(start_port, end_port)
    if max_workers < 1:
        raise ValueError("max_workers must be at least 1.")
    if max_workers > MAX_ALLOWED_WORKERS:
        raise ValueError(f"max_workers cannot exceed {MAX_ALLOWED_WORKERS} (got {max_workers}).")
    if timeout <= 0:
        raise ValueError("timeout must be a positive number.")

    results: list[tuple[int, str]] = []
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = [
            executor.submit(scan_port, target_ip, port, timeout)
            for port in range(start_port, end_port + 1)
        ]
        for future in as_completed(futures):
            result = future.result()
            if result is not None:
                results.append(result)

    return sorted(results)


def build_parser() -> argparse.ArgumentParser:
    """Construct command-line argument parser for non-interactive and script usage."""
    parser = argparse.ArgumentParser(
        prog="kns-scanner",
        description="Kanak Network Security Scanner: Lightweight authorization-only TCP port scanner.",
    )
    parser.add_argument(
        "-t",
        "--target",
        dest="target",
        help="Target hostname or IPv4 address to scan.",
    )
    parser.add_argument(
        "-p",
        "--ports",
        dest="ports",
        help="Port or port range to scan (e.g. '80' or '20-1024'). Defaults to 1-1024 if unspecified.",
    )
    parser.add_argument(
        "-s",
        "--start-port",
        dest="start_port",
        type=int,
        default=DEFAULT_START_PORT,
        help=f"Starting port for scan (default: {DEFAULT_START_PORT}).",
    )
    parser.add_argument(
        "-e",
        "--end-port",
        dest="end_port",
        type=int,
        default=DEFAULT_END_PORT,
        help=f"Ending port for scan (default: {DEFAULT_END_PORT}).",
    )
    parser.add_argument(
        "-w",
        "--workers",
        dest="max_workers",
        type=int,
        default=DEFAULT_MAX_WORKERS,
        help=f"Maximum concurrent worker threads (default: {DEFAULT_MAX_WORKERS}, max: {MAX_ALLOWED_WORKERS}).",
    )
    parser.add_argument(
        "--timeout",
        dest="timeout",
        type=float,
        default=DEFAULT_TIMEOUT_SECONDS,
        help=f"Socket timeout in seconds (default: {DEFAULT_TIMEOUT_SECONDS}s).",
    )
    parser.add_argument(
        "--json",
        dest="json_output",
        action="store_true",
        help="Output results in JSON format.",
    )
    parser.add_argument(
        "-v",
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Entry point for both interactive and CLI usage.

    Returns:
        int: 0 on success, 1 on operational error, 2 on argument error.
    """
    parser = build_parser()
    args = parser.parse_args(argv)

    # Determine target (from CLI argument or interactive prompt)
    target = args.target
    if not target:
        # If no arguments provided in CLI, fallback to interactive prompt
        if argv is None or len(argv) == 0:
            print("=" * 50)
            print("      Kanak Network Security Scanner")
            print("=" * 50)
            try:
                target = input("Enter target IP or domain: ").strip()
            except (EOFError, KeyboardInterrupt):
                print("\nScan aborted by user.")
                return 1
        if not target:
            print("Invalid target: a hostname or IP address is required.", file=sys.stderr)
            return 1

    try:
        clean_target, target_ip = validate_target(target)
    except ValueError as exc:
        print(f"Target error: {exc}", file=sys.stderr)
        return 1

    # Determine port range
    try:
        if args.ports:
            start_port, end_port = parse_port_range(args.ports)
        else:
            start_port, end_port = validate_port_range(args.start_port, args.end_port)
    except ValueError as exc:
        print(f"Port range error: {exc}", file=sys.stderr)
        return 1

    start_time = datetime.now(timezone.utc)

    if not args.json_output:
        print(f"\nScanning Target: {clean_target} ({target_ip})")
        print(f"Port Range: {start_port} - {end_port} (Workers: {args.max_workers}, Timeout: {args.timeout}s)")
        print(f"Start Time (UTC): {start_time.isoformat()}")
        print("-" * 50)

    try:
        open_ports = scan_target(
            target_ip=target_ip,
            start_port=start_port,
            end_port=end_port,
            max_workers=args.max_workers,
            timeout=args.timeout,
        )
    except ValueError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 1

    end_time = datetime.now(timezone.utc)
    duration_s = (end_time - start_time).total_seconds()

    if args.json_output:
        payload = {
            "target": clean_target,
            "ip": target_ip,
            "start_port": start_port,
            "end_port": end_port,
            "start_time": start_time.isoformat(),
            "end_time": end_time.isoformat(),
            "duration_seconds": duration_s,
            "open_ports": [
                {"port": p, "service": s}
                for p, s in open_ports
            ],
            "total_open": len(open_ports),
        }
        print(json.dumps(payload, indent=2))
    else:
        for port, banner in open_ports:
            print(f"Port {port:5d} OPEN | Service: {banner}")
        print("-" * 50)
        print(f"Open ports found: {len(open_ports)}")
        print(f"Scan completed in {duration_s:.2f} seconds at {end_time.isoformat()}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
