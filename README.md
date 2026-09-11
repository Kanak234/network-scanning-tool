# Kanak Network Security Scanner (kns-scanner)

[![CI](https://github.com/Kanak234/network-scanning-tool/actions/workflows/ci.yml/badge.svg)](https://github.com/Kanak234/network-scanning-tool/actions/workflows/ci.yml)
[![CodeQL](https://github.com/Kanak234/network-scanning-tool/actions/workflows/codeql.yml/badge.svg)](https://github.com/Kanak234/network-scanning-tool/actions/workflows/codeql.yml)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python: 3.9+](https://img.shields.io/badge/Python-3.9%2B-blue.svg)](https://www.python.org/)
[![Coverage: 98%](https://img.shields.io/badge/Coverage-98%25-brightgreen.svg)](#testing)

A lightweight, authorization-only TCP port scanner and service banner discovery tool built using the Python standard library. It provides bounded thread-pool concurrency, strict input sanitization, deterministic socket lifecycle management, and structured JSON output.

---

## Key Features

- **Zero Runtime Dependencies:** Built strictly on the Python standard library (`socket`, `concurrent.futures`, `argparse`, `json`).
- **Flexible CLI & Interactive Workflow:** Supports non-interactive command-line flags for scripting as well as interactive prompts when invoked with no arguments.
- **Structured JSON Output:** Pass `--json` to output machine-parseable scan telemetry for CI pipelines, SIEM ingest, or security audits.
- **Resource Exhaustion Defense:** Bounded worker pool (capped at 512 threads) and context-managed sockets prevent descriptor leaks and system saturation.
- **Robust Input Validation:** Strict regex and hostname resolution checks prevent malformed strings and command injection.

---

## Installation

### From Source
```bash
git clone https://github.com/Kanak234/network-scanning-tool.git
cd network-scanning-tool
pip install .
```

### Development Mode
```bash
pip install -e .[dev]
```

---

## Usage

### Command Line Interface (CLI)

```bash
# Scan default port range (1-1024) on target
kns-scanner -t 127.0.0.1

# Scan custom port range with 128 workers and 0.5s timeout
kns-scanner -t 127.0.0.1 -p 20-1000 -w 128 --timeout 0.5

# Scan a single port
kns-scanner -t scanme.nmap.org -p 80

# Generate structured JSON output
kns-scanner -t 127.0.0.1 -p 80-443 --json
```

### Interactive Mode

Running without arguments automatically triggers the interactive prompt:
```bash
kns-scanner
# or
python3 kns_scanner.py
```

### CLI Reference

| Flag | Long Flag | Description | Default |
|---|---|---|---|
| `-t` | `--target` | Target hostname or IPv4 address | Interactive prompt |
| `-p` | `--ports` | Port or range (`80` or `20-1024` or `20:1024`) | `1-1024` |
| `-s` | `--start-port` | Explicit start port | `1` |
| `-e` | `--end-port` | Explicit end port | `1024` |
| `-w` | `--workers` | Maximum concurrent worker threads (max: 512) | `64` |
| | `--timeout` | Socket connection timeout in seconds | `1.0s` |
| | `--json` | Emit structured JSON output | `False` |
| `-v` | `--version` | Display version information | |

---

## JSON Output Schema

```json
{
  "target": "127.0.0.1",
  "ip": "127.0.0.1",
  "start_port": 80,
  "end_port": 8080,
  "start_time": "2026-09-11T18:15:00.000000+00:00",
  "end_time": "2026-09-11T18:15:02.500000+00:00",
  "duration_seconds": 2.5,
  "open_ports": [
    {
      "port": 80,
      "service": "Apache/2.4.58"
    }
  ],
  "total_open": 1
}
```

---

## Testing

The test suite runs with zero synthetic mocks against real local loopback (`127.0.0.1`) ephemeral servers:

```bash
# Run pytest with coverage report
pytest -v --cov=kns_scanner --cov-report=term-missing

# Run code style and typing checks
ruff check .
mypy kns_scanner.py
```

---

## Containerization

A hardened, multi-stage unprivileged container image is provided:

```bash
# Build image
docker build -t kns-scanner .

# Run scan inside container
docker run --rm kns-scanner -t 127.0.0.1 -p 80
```

---

## Security & Ethical Disclaimer

**Authorization Required:** Point this tool strictly at systems and networks you own or possess documented authorization to probe. Unauthorized scanning may violate federal, state, and international cyber laws. See [SECURITY.md](SECURITY.md) for vulnerability disclosure protocols and policy details.

---

## License

This project is licensed under the [Apache License 2.0](LICENSE).
