# Clinquiry security analysis

Copyright 2026 Roy Woods. Licensed under the Apache License, Version 2.0. Analysis date 2026-11-13 (America/New_York).

Scope: this repository (API, portal, shared core, CI, container files). Inputs: the 2026-11-13
evaluations of ZIP A (clinquiry), ZIP C (Clinquiry Portal rx20) and ZIP D (Clinquiry Java), plus local scans.

## 1. Findings carried from the evaluations and how they are handled

| ID | Sev. | Finding (source) | Resolution in this repo |
|---|---|---|---|
| A-1 | High | No per-user authn/authz; viewability not enforced (A) | **Fixed.** Per-actor tokens; `Clinquiry._require_view` on every patient path; admin-only management. Tests: `test_provider_sees_only_viewable`, `test_idor_blocked_over_http` |
| A-2 | High | Reads unaudited; `X-Actor` spoofable (A) | **Fixed.** Actor from token; all reads audited. `test_actor_comes_from_token_not_header`, `test_reads_are_audited_with_actor` |
| A-3 | Med | `bool("false")` granted viewability (A) | **Fixed.** `core.parse_bool`. `test_viewable_false_string_revokes` |
| A-4 | Med | SQLite connections never closed (A) | **Fixed.** `SQLiteStore.connect` closes; pytest runs with `-W error::ResourceWarning`. `test_connections_are_closed` |
| A-5 | Med | No request size cap / timeouts (A) | **Fixed.** 1 MiB cap (413), 15 s socket timeout. `test_body_size_cap` |
| A-6 | Med | Unhandled sqlite errors (A) | **Fixed.** 409 for integrity errors without internals; generic 500 otherwise |
| A-7 | Low | 404 for bad input (A) | **Fixed.** 400. `test_bad_input_is_400_not_404` |
| A-8 | Low | Loopback had no auth (A) | **Fixed.** Token always required except `/health` |
| A-9 | Low | Plaintext storage (A) | **Residual.** SQLite not encrypted; deploy on encrypted volume (see §3) |
| A-10 | Low | Image URL scheme unrestricted (A) | **Fixed.** `https://` only. `test_image_url_must_be_https` |
| A-11 | Low | No CI (A) | **Fixed.** `.github/workflows/ci.yml` |
| A-12 | Low | N+1 record search (A) | **Fixed.** Single query |
| C-1 | Crit | Hard-coded DB superuser credentials (C) | **Not carried.** No legacy config copied; no credentials in source; portal secret from env/file; gitleaks + semgrep clean |
| C-2 | High | IDOR: patient selected from URL (C) | **Fixed.** Every procedure checks visibility; 404 otherwise. `test_idor_blocked_in_portal` |
| C-3 | High | No TLS (C) | **Fixed/ready.** `--tls-cert/--tls-key`; plain HTTP beyond loopback refused; Secure cookies + HSTS by default |
| C-4 | High | Clear-text password compare; 16-char truncation (C) | **Fixed.** scrypt, full-length, constant time, lockout. `test_password_not_truncated`, `test_wrong_password_and_lockout` |
| C-5 | High | 95 unencoded template outputs (XSS) (C) | **Fixed.** Jinja2 autoescape + CSP. `test_output_is_escaped` |
| C-6 | Med | No CSRF tokens (18 forms) (C) | **Fixed.** Token on every POST. `test_login_requires_csrf`, `test_logout_requires_csrf` |
| C-7 | Med | Client-side-only logout (C) | **Fixed.** Server-side sessions; idle/absolute expiry. `test_logout_is_server_side` |
| C-8 | Med | Full SSN displayed; no audit (C) | **Fixed.** No SSN in schema; portal reads audited. `test_tabs_render_records` |
| C-9 | Med | `patient_id` vs `curr_patient` state mismatch (C) | **Fixed.** Single path parameter, no session patient state |
| C-10 | Low | Broken links/obsolete HTML (C) | **Fixed.** New templates |
| D-1 | Crit | SQL injection via client-built WHERE (D) | **Not carried.** Custom query builder dropped; all SQL parameterised; no dynamic SQL |
| D-2 | High | Hard-coded `sa` password (D) | **Not carried.** |
| D-3 | High | Plain HTTP; EOL runtimes (D) | **Not carried.** Python 3.10+, TLS option |
| D-4 | High | PHI-bearing debug log (D) | **Fixed.** Access log has method, path (no query), status only |

## 2. Additional controls added

Security headers (CSP, X-Frame-Options, nosniff, no-referrer, no-store, HSTS when TLS) on API and
portal; SameSite=Strict HttpOnly cookies; timing-equalised login for unknown users; tokens shown
once and stored as SHA-256; audit details scrubbed of `ssn`/`password`/`token`/`secret` keys;
container non-root, read-only root FS, `no-new-privileges`, all capabilities dropped, port
published on loopback only, base image pinned by digest; CI with `contents: read`, SHA-pinned
actions, `persist-credentials: false`, checksum-verified scanner downloads.

## 3. Residual risks

| Risk | Rating | Mitigation / owner action |
|---|---|---|
| SQLite at rest unencrypted (names, DOB, record text) | Medium | Encrypted volume; synthetic data only until reviewed |
| No API rate limiting; portal lockout is per-account (allows targeted lockout DoS) | Low-Med | Rate-limit at proxy |
| Flask dev server used by `serve-portal` | Low | Use `clinquiry.wsgi:app` under a WSGI server behind TLS for anything beyond evaluation |
| TLS handshake in stdlib server is not hardened against slow clients | Low | Prefer TLS proxy |
| Token compromise grants the actor's rights until revoked; no expiry | Low-Med | Rotate via `revoke-token`; expiry is a planned extension |
| Provider-chosen patient lists and appointments not scoped by department/organisation | Low | Single-organisation research use |
| Semgrep registry rules fetched at CI time (not pinned) | Low | Pin rule snapshot if reproducibility needed |
| Docker image not built/tested in this environment (no Docker) | Info | Build in CI or locally before use |
| Rights to legacy designs unverified | n/a (legal) | See PROVENANCE.md |

## 4. Scan results

See §5 (filled from `scripts/scan.sh`; raw outputs in `docs/scan-results/`).

## 5. Local scan results

Run with `scripts/scan.sh` on 2026-11-13 (America/New_York) against commit
`40ad2f2bc463b2b5646352b07171911c017a8a84` (the initial import). Raw outputs are in `docs/scan-results/`;
`SUMMARY.json` is machine-readable.

| Tool | Version | Result |
|---|---|---|
| pytest | 9.2.0 (Python 3.13.5; also run on 3.10.22) | 58 passed, 0 failed |
| Ruff | 0.17.5 (rules E,F,W,I,B,S,UP) | All checks passed! |
| Gitleaks | 8.21.2 | history: 1 commit(s), 0 findings; working tree: 0 findings |
| Semgrep | 1.184.0 (p/python, p/secrets, p/security-audit, p/flask) | 245 rules, 0 findings, 0 errors |
| OSV-Scanner | 1.9.2 | no issues across 91 locked packages (17 + 7 + 67); 6 reviewed exceptions (below) |
| Syft | 1.18.1 | SBOM `sbom.cdx.json`, CycloneDX 1.6, 94 components |

**Reviewed OSV exceptions** (`osv-scanner.toml`, expire 2027-02-13): GHSA-5h93-6whr-6q8j,
GHSA-84m7-p3x7-pcfv, GHSA-rwrf-2pqf-9j8j, GHSA-w4fh-qvv9-3v23 (mcp 1.29.0) and GHSA-mf5v-w3w3-f6cg,
GHSA-xcq7-p3pf-p88h (opentelemetry-api 1.37.0). Both are exact pins of the Semgrep CLI and appear
only in `requirements/ci-tools-requirements.txt`; they are not runtime or development
dependencies of this project and are not exercised by `semgrep scan`. **No runtime or dev
dependency has a known vulnerability.**

Not run locally: GitHub Actions itself (no repository exists yet), Docker image build/scan (no
Docker in the build environment).

