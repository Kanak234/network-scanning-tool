# Kanak Network Security Scanner

A small TCP port scanner in a single Python file (`kns_scanner.py`). It resolves
a target host, scans a range of ports with a thread pool, and prints which ones
are open along with how long the scan took.

## Run

```bash
python3 kns_scanner.py
```

It prompts for a target IP or domain interactively, then scans and reports.

## Requires

- Python 3 (standard library only — `socket`, `threading`, `datetime`). No
  third-party packages, no `requirements.txt` needed.

## Scope and ethics

Point it only at hosts you own or are explicitly authorised to test. Port
scanning systems you do not control can be illegal.

## Also in this repo

`Rigved AI Web Application Project Summary` (PDF + PPTX) — project documentation
that accompanies the scanner.

## Status

Working. Single-file; the port range is set in the source — edit `kns_scanner.py`
to change it.
