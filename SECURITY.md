# Security Policy & Responsible Usage

## Authorization & Legal Warning

`kns-scanner` is an authorization-only diagnostic network scanning tool intended strictly for:
- Auditing systems and subnets that you own or manage.
- Systems where you possess explicit, documented permission from the owner to perform network probing.

Unauthorized network scanning, service interrogation, or port enumeration may violate local, national, or international computer crime laws (such as the US Computer Fraud and Abuse Act 18 U.S.C. § 1030, or the Indian Information Technology Act 2000 Section 43/66). The maintainer assumes no liability for misuse or damage caused by this software.

## Threat Model & Design Safeguards

- **Input Validation:** All targets undergo strict domain/IPv4 regex matching before resolution, preventing shell injection or command injection.
- **Resource Exhaustion Defense:** Worker threads are strictly capped at `MAX_ALLOWED_WORKERS` (512) to prevent denial-of-service or thread/socket descriptor starvation on the host.
- **Reliable Cleanup:** Sockets are wrapped in context managers (`with socket.socket(...)`), guaranteeing deterministic descriptor closure even on timeout or connection termination.
- **Non-Invasive Probing:** Probing performs non-destructive standard TCP three-way handshakes (`connect_ex`) and passive banner inspection (`recv`). It does not send exploit payloads or fuzz target ports.

## Reporting a Vulnerability

If you identify a vulnerability or security risk in `kns-scanner`:
1. Do not file a public issue.
2. Email security findings directly to the author at: `kanakprabhakar72@gmail.com`.
3. Provide a reproduction script, steps to reproduce, and affected runtime versions.
4. Security reports will receive acknowledgment within 48 hours.
