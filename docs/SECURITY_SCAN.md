# Security scan summary (Rust port branch)

Copyright 2026 Roy Woods. Research and non-clinical use only. Synthetic data only. No real PHI.

This note records the scan posture for the Rust port. Existing Python scanners stay in CI.

## Python / repository scanners (unchanged jobs)

| Tool | Role |
|---|---|
| pytest | Python unit/integration suite |
| ruff | Python lint, including `rust/parity/*.py` |
| gitleaks | secret scan over full history |
| semgrep | Python/secrets/security-audit/flask |
| osv-scanner | hashed Python locks + `osv-scanner.toml` |
| Syft SBOM | CycloneDX of the tree |

CI-only Semgrep pins (`mcp 1.29.0`, `wcmatch 8.5.2`) use time-boxed `osv-scanner.toml` ignores, including `GHSA-qx49-fqc8-xw99` and `GHSA-53pm-wgxf-c6qf` through 2027-02-13.

## Rust scanners

| Tool | Command |
|---|---|
| rustfmt | `cargo fmt --check` |
| clippy | `cargo clippy --features ai --all-targets -- -D warnings` |
| cargo test | `cargo test --features ai` |
| parity | `python rust/parity/check.py --check` |
| cargo audit | `cargo audit` |
| cargo deny | `cargo deny check` (OSI-approved licenses only) |

Both the repository `LICENSE` file and the Rust crate metadata license are Apache-2.0.

Local results on this branch (2026-12-19):

| Check | Result |
|---|---|
| pytest | 166 passed |
| ruff | All checks passed |
| cargo fmt / clippy / test | pass; 8 cargo tests |
| parity `--check` | gap 0 / fail 0 |
| cargo audit | no vulnerabilities |
| cargo deny | advisories, bans, licenses, sources ok |

## Residual notes

* SQLite files are not encrypted at rest.
* AI remains advisory and off by default (`REPO_AI_ENABLED` / `REPO_AI_DISABLED`).
* Synthetic demo data only; not a medical device.
