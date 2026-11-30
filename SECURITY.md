# Security Policy

## Reporting a Vulnerability

**Please do not open a public GitHub issue for security vulnerabilities.**

Hyperion handles credential substitution and human-in-the-loop authorization for autonomous agents. If you discover a security issue, please report it privately via GitHub Private Vulnerability Reporting:

- **Report privately:** <https://github.com/aetosdios27/hyperion/security/advisories/new>

Include a clear description of the vulnerability, affected component (`hyperion-core`, `hyperion-proxy`, `hyperion-cli`, or `ui`), reproduction steps or proof of concept, and potential impact. Do not include real API keys or production credentials in reports.

## Supported Versions

Hyperion is currently in active pre-1.0 development on `main`. Security fixes apply to the latest commit on `main`.

## Core Security Invariants

All changes to Hyperion must uphold these non-negotiable invariants:

1. **Zero Secret Leakage:** Real secret values must never appear in logs (`tracing`, `println!`), error strings, SQLite audit rows, or child process environment variables. Only placeholder names (e.g., `HYP_GHOST_OPENAI`) or redacted hashes may be recorded.
2. **Memory & Storage Hygiene:** Zeroize secret material where practical and never persist decrypted real secrets to disk.
3. **Fail Closed:** If the policy engine errors, a secret cannot be resolved safely, or a Freeze-and-Escalate channel drops or times out, the proxy must deny the request. Never fail open.
4. **Capability URLs:** Escalation links must use cryptographically random, single-use, short-lived signed tokens.
5. **Memory Safety:** `#![forbid(unsafe_code)]` across all workspace crates unless explicitly justified and isolated.
