# Changelog

Copyright 2026 Roy Woods. Licensed under the Apache License, Version 2.0.

## 0.2.0 — 2026-12-25 (Initial public Apache-2.0 release)

### Added
- Public Apache-2.0 release of **Clinquiry** (`woodrobuda/clinquiry`), a Python and Rust provider
  information exchange API and server-rendered provider portal for research and non-clinical use
  with synthetic data only.
- Per-user patient access control, SHA-256 hashed bearer tokens, scrypt password hashing, CSRF
  protection, read auditing, and synthetic demo data generator (`seed-demo`).
- Optional read-only advisory AI access layer (`clinquiry.ai` / Rust `ai` feature), off by default
  with `REPO_AI_ENABLED` / `REPO_AI_DISABLED` kill switch.
- Full Rust port (`rust/`) with differential golden parity harness, `cargo audit`, and `cargo deny`.
