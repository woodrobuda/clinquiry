# Clinquiry — physician information exchange API and Clinquiry Portal provider portal

Copyright 2026 Roy Woods. Licensed under the Apache License, Version 2.0 (see [LICENSE](LICENSE)).
**Non-clinical / research use only — not a medical device. Synthetic data only; do not use with real PHI or patient data.**

Clinquiry is a Python/SQLite service for a physician's view of a patient folder: patient directory,
fifteen clinical record categories, appointments, per-user patient lists and viewability, caution
flags, adverse reactions and image references. It has two front ends on one database:

| Front end | Module | Port | Audience |
|---|---|---|---|
| JSON API (stdlib `http.server`) | `clinquiry.api` | 8083 | integrations, admin tooling |
| Provider portal (Flask + autoescaped Jinja2) | `clinquiry.portal` | 8084 | signed-in providers |

Includes both a Python reference implementation and a verified Rust port (`rust/`). See [docs/PROVENANCE.md](docs/PROVENANCE.md).

## Quick start (loopback, synthetic data)

```bash
python -m venv .venv && . .venv/bin/activate
python -m pip install --require-hashes -r requirements/dev-requirements.txt
export PYTHONPATH=src
python -m clinquiry create-user --username admin1 --role admin
python -m clinquiry seed-demo --admin admin1                 # freshly generated synthetic patients
python -m clinquiry create-token --actor admin1 --role admin # prints a bearer token once
python -m clinquiry serve                                    # API on http://127.0.0.1:8083
```

Portal:

```bash
python -m clinquiry set-password --username demo-provider --generate-password   # printed once
export CLINQUIRY_PORTAL_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
python -m clinquiry serve-portal --insecure-cookies          # loopback testing only; http://127.0.0.1:8084
```

Full instructions: [docs/USER_MANUAL.md](docs/USER_MANUAL.md) (also [DOCX](docs/USER_MANUAL.docx); portal look:
[docs/WEB_UI.md](docs/WEB_UI.md)). Architecture, data model, API and
extension points: [docs/DEVELOPER_SPEC.md](docs/DEVELOPER_SPEC.md). Requirements:
[docs/REQUIREMENTS.md](docs/REQUIREMENTS.md). Security: [SECURITY.md](SECURITY.md) and
[docs/SECURITY_ANALYSIS.md](docs/SECURITY_ANALYSIS.md).

## What changed from the prototype

* Per-user access control enforced everywhere (providers see only patients granted to them).
* Audit actor comes from the authenticated bearer token; `X-Actor` is ignored; reads are audited.
* Strict boolean parsing (`"false"` no longer grants viewability), connections always closed,
  1 MiB body cap, socket timeouts, 400/404/403/409 mapping, single-query record search.
* TLS-ready: `--tls-cert/--tls-key`, and plain HTTP beyond loopback is refused unless
  `--behind-tls-proxy` is given.
* New provider portal with scrypt passwords, lockout, server-side sessions, CSRF tokens,
  autoescaped templates and a strict Content-Security-Policy. No credentials in source.

## Development gate

```bash
ruff check . && python -m pytest && scripts/scan.sh
```

CI (`.github/workflows/ci.yml`) runs tests on Python 3.10/3.12/3.13, Ruff, Gitleaks over full
history, Semgrep, OSV-Scanner and a CycloneDX SBOM via Syft, with read-only permissions and
SHA-pinned actions. Latest local results are in [docs/scan-results/](docs/scan-results/).

## Rust port

A behaviour-compatible Rust implementation lives in [`rust/`](rust/). The Python package is unchanged.
Build with `cargo build --manifest-path rust/Cargo.toml`. Parity: `python rust/parity/check.py --check`.
See [docs/PARITY_REPORT.md](docs/PARITY_REPORT.md) and [docs/DEVELOPER_SPEC.md](docs/DEVELOPER_SPEC.md).

## AI access (read-only, advisory)

An MCP server and a web chat can answer questions about this data without changing it:
`python -m clinquiry.ai mcp` (stdio) or `python -m clinquiry.ai web` (http://127.0.0.1:8765). The model
backend is any OpenAI-compatible endpoint, local models included, and is off by default. See
[docs/AI_ACCESS.md](docs/AI_ACCESS.md) for setup, the tool list and the security model.

**AI kill switch.** AI access is off unless `REPO_AI_ENABLED=1` is set, and `REPO_AI_DISABLED=1` always forces it off, even when a model, URL or API key is configured. When it is off, the AI command exits (code 3) before touching the database or any model, no MCP tools or chat routes exist, and the application runs normally without the AI dependencies. To remove AI entirely, see [Remove AI access entirely](docs/AI_ACCESS.md#remove-ai-access-entirely).
