"""Small, authorization-only TCP port scanner using the Python standard library.

The scanner keeps the original interactive workflow while adding bounded
concurrency, explicit input validation, and reliable socket cleanup. It is
intended for users who need a simple diagnostic scanner for systems they own
or are explicitly authorized to test; it does not attempt stealth scanning,
service exploitation, credential attacks, or vulnerability assessment.
"""

import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

DEFAULT_START_PORT = 1
DEFAULT_END_PORT = 1024
DEFAULT_TIMEOUT_SECONDS = 1.0
DEFAULT_MAX_WORKERS = 64


def validate_port_range(start_port: int, end_port: int) -> tuple[int, int]:
    """Validate a TCP port range before any network connections are attempted."""
    if not 1 <= start_port <= 65535:
        raise ValueError("Start port must be between 1 and 65535.")
    if not 1 <= end_port <= 65535:
        raise ValueError("End port must be between 1 and 65535.")
    if start_port > end_port:
        raise ValueError("Start port cannot be greater than end port.")
    return start_port, end_port


def scan_port(target_ip: str, port: int, timeout: float = DEFAULT_TIMEOUT_SECONDS) -> tuple[int, str] | None:
    """Probe one TCP port and return its number and banner when it is open."""
    # Context-managed sockets guarantee descriptor cleanup when network calls
    # fail, preventing resource leaks during larger scans.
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
) -> list[tuple[int, str]]:
    """Scan a validated range with bounded concurrency and return open ports."""
    validate_port_range(start_port, end_port)
    if max_workers < 1:
        raise ValueError("max_workers must be at least 1.")

    results: list[tuple[int, str]] = []
    # A bounded worker pool avoids creating one OS thread per port, keeping
    # resource usage predictable without adding third-party dependencies.
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = [
            executor.submit(scan_port, target_ip, port)
            for port in range(start_port, end_port + 1)
        ]
        for future in as_completed(futures):
            result = future.result()
            if result is not None:
                results.append(result)

    return sorted(results)


def main() -> None:
    """Run the interactive scanner for an authorized target."""
    print("=" * 50)
    print("      Kanak Network Security Scanner")
    print("=" * 50)

    target = input("Enter target IP or domain: ").strip()
    if not target:
        print("Invalid target: a hostname or IP address is required.")
        return

    try:
        target_ip = socket.gethostbyname(target)
    except socket.gaierror:
        print("Invalid target: hostname could not be resolved.")
        return

    print(f"\nScanning Target: {target_ip}")
    print(f"Start Time: {datetime.now()}")
    print("-" * 50)

    try:
        open_ports = scan_target(target_ip)
    except ValueError as exc:
        print(f"Configuration error: {exc}")
        return

    for port, banner in open_ports:
        print(f"Port {port} OPEN | Service: {banner}")

    print("-" * 50)
    print(f"Open ports found: {len(open_ports)}")
    print(f"Scan Completed at: {datetime.now()}")


if __name__ == "__main__":
    main()
