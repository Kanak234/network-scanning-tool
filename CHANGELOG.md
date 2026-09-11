# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-09-11

### Added
- **Production CLI & Scripting Support:**
  - Modern argument parser supporting flags: `--target` (`-t`), `--ports` (`-p`), `--start-port` (`-s`), `--end-port` (`-e`), `--workers` (`-w`), `--timeout`, `--json`, and `--version` (`-v`).
  - Structured JSON output mode (`--json`) for automated pipeline ingestion and security audits.
  - Interactive prompt fallback when run without CLI arguments in terminal environments.
- **Packaging & Installation:**
  - Modern `pyproject.toml` configuration exposing the console entrypoint `kns-scanner = kns_scanner:main`.
  - Multi-stage unprivileged `Dockerfile` (`python:3.12-alpine`) executing under UID 10001 (`kns`).
- **Comprehensive Automated Test Suite:**
  - Added `tests/test_scanner_extended.py` containing 29 real loopback socket tests.
  - Total test count increased from 10 to 39 tests with 100% pass rate.
  - Measured line coverage raised from 43% to **98.00%** on `kns_scanner.py`.
- **Security & Quality:**
  - Strict target validation rejecting malformed characters, invalid syntax, and command injection payloads.
  - Upper concurrency bound (`MAX_ALLOWED_WORKERS = 512`) protecting against socket descriptor exhaustion.
  - Automated GitHub Actions CI matrix across Python 3.10, 3.11, 3.12, and 3.13.
  - Added GitHub CodeQL static analysis workflow and Dependabot dependency management.
  - Formal `SECURITY.md` establishing authorization-only scanning policy and vulnerability disclosure protocol.
  - Automated release packaging workflow with SHA256 checksums.

## [0.1.0] - 2026-09-08

### Added
- Initial TCP port scanning logic using Python standard library `socket` and `ThreadPoolExecutor`.
