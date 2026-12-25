# Clinquiry developer specification

Copyright 2026 Roy Woods. Licensed under the Apache License, Version 2.0.

## 1. Architecture

```
            +---------------------------+        +-----------------------------+
 HTTP/JSON  | clinquiry.api.Handler          |        | clinquiry.portal (Flask app)     |  HTML
 ---------->| (core.JSONHandler)        |        |  routes -> procedures.py    |<--------
            +-------------+-------------+        +--------------+--------------+
                          |                                     |
                          v                                     v
            +---------------------------------------------------------------+
            | clinquiry.service.Clinquiry  (core.SQLiteStore)                          |
            |  access control (_acting_user, can_view, _require_view/admin)  |
            |  audit (core.SQLiteStore.audit)    tokens (api_tokens)         |
            +-------------------------------+-------------------------------+
                                            v
                                   SQLite (one file)
```

| Module | Responsibility |
|---|---|
| `clinquiry/core.py` | Shared hardened core, byte-identical across clinquiry, aliastry, casendex and visittray: connection context manager, tokens, audit, strict parsers, JSON handler, TLS server, common CLI |
| `clinquiry/service.py` | Domain service and all access-control decisions |
| `clinquiry/api.py` | Route table (method, regex, minimum token role, function) |
| `clinquiry/passwords.py` | scrypt hashing (n=2^14, r=8, p=1, 16-byte salt), constant-time verify |
| `clinquiry/portal/__init__.py` | Flask app factory: sessions, CSRF, headers, routes |
| `clinquiry/portal/procedures.py` | Python equivalents of the 8 rx20 stored procedures |
| `clinquiry/demo.py` | Fresh synthetic data generator |
| `clinquiry/cli.py`, `clinquiry/wsgi.py` | CLI and WSGI entry points |

**Stack decision.** The API keeps the prototype's standard-library style (no runtime dependency
for the API). The portal needs HTML forms, sessions and templating, so it uses Flask 3 + Jinja2,
whose autoescaping is on for `.html` templates — this removes the 95 unescaped outputs (C-5) by
construction. SQLAlchemy was considered and not used: both front ends share one small SQLite
schema already accessed through parameterised `sqlite3` queries, and a second data layer would
add dependencies and divergence without a benefit at this size. CSRF is implemented directly
(session token + `hmac.compare_digest`) instead of Flask-WTF to keep the dependency set to Flask.
Passwords use stdlib `hashlib.scrypt` instead of argon2 for the same reason.

## 2. Data model (SQLite)

| Table | Key columns | Notes |
|---|---|---|
| `patients` | `patient_id` PK, `mrn` UNIQUE, names, `birth_date`, `sex`, `language`, address, `phone`, `caution_bits`, `adverse_reactions` | no SSN column |
| `app_users` | `user_id` PK, `username` UNIQUE, `role` (`provider`/`admin`), `password_hash` (scrypt), `active`, `failed_logins`, `locked_until` | |
| `patient_viewable` | (`user_id`, `patient_id`) | the access-control list |
| `patient_lists` | (`user_id`, `patient_id`) | personal lists; only returned while viewable |
| `appointments` | `appointment_id` PK, `patient_id`, `provider_user_id`, `starts_at`, `status` | status in scheduled/arrived/completed/cancelled/no-show |
| `patient_records` | `record_id` PK, `patient_id`, `record_type` CHECK, `occurred_at`, `title`, `payload` JSON | |
| `patient_images` | `image_id` PK, `patient_id`, `image_url` (https only), `caption` | |
| `portal_sessions` | `session_id` PK (random 256-bit), `user_id`, `created_at`, `last_seen_at` | server-side sessions |
| `api_tokens` | `token_id`, `actor`, `role`, `token_sha256` UNIQUE, `revoked_at` | core |
| `audit_log` | `event_id`, `actor`, `action`, `entity_type`, `entity_id`, `details` JSON, `created_at` | core; sensitive keys scrubbed |

### Legacy mapping (design reference)

| rx20 procedure | Legacy columns bound | Clinquiry equivalent |
|---|---|---|
| `dbo.ver_log` | login_id, provider_id, sysrole | `procedures.ver_log` (scrypt verify, lockout) |
| `dbo.get_user_name` | provider_id, first/last name, prefix, suffix | `procedures.get_user_name` |
| `dbo.avaiblelist` | first_name, last_name, patient_id | `procedures.avaiblelist` (viewable set) |
| `dbo.get_patient_name` | first_name, last_name | `procedures.get_patient_name` (access-checked) |
| `dbo.appointmentlist` | apt_date, appointment_id, remarks, names, patient_id | `procedures.appointmentlist` |
| `dbo.filteredlist` | first_name, last_name, patient_id | `procedures.filteredlist` (own list + prefix filter) |
| `dbo.get_patient_info` | demographics incl. **ssn**, sys_role, doctor | `procedures.get_patient_info` (no SSN; tab records) |
| `dbo.getdemographics` | demographics | `procedures.getdemographics` |

## 3. Access-control rules

1. Every API request needs a valid, unrevoked token; the route's minimum role is checked first.
2. The token's actor must be an active `app_users` row (403 otherwise).
3. Admin users may see all patients; providers only those in `patient_viewable` for them.
4. A non-visible patient is reported as 404 (no existence oracle).
5. Creating patients and users and changing visibility require an admin user.
6. Lists of other users are only visible to admins.
7. Every read and write appends an `audit_log` row with the authenticated actor.

## 4. API

See the endpoint table in [USER_MANUAL.md §4](USER_MANUAL.md#4-running-the-json-api). Routes are
declared in `clinquiry.api.Handler.routes`; each route function has the signature
`(service, principal, path_params, query, body) -> (status, json_body)`.

## 5. Configuration

| Setting | Where | Default |
|---|---|---|
| Database path | `--database`, `CLINQUIRY_DATABASE` | `clinquiry.sqlite3` |
| API bind | `serve --host --port` | `127.0.0.1:8083` |
| API TLS | `serve --tls-cert --tls-key` (TLS ≥ 1.2) | off |
| Trusted proxy | `serve --behind-tls-proxy` | off (non-loopback refused) |
| Portal secret | `CLINQUIRY_PORTAL_SECRET_KEY_FILE` or `CLINQUIRY_PORTAL_SECRET_KEY` (≥ 32 chars) | required |
| Portal bind/TLS | `serve-portal --host --port --tls-cert --tls-key` | `127.0.0.1:8084` |
| Portal cookies over HTTP | `serve-portal --insecure-cookies` | off |
| Limits | `core.MAX_BODY_BYTES` 1 MiB, `REQUEST_TIMEOUT_SECONDS` 15; portal `MAX_CONTENT_LENGTH` 64 KiB | |
| Session timeouts | `procedures.IDLE_TIMEOUT` 30 min, `ABSOLUTE_TIMEOUT` 8 h | |
| Lockout | `procedures.MAX_FAILED_LOGINS` 5, `LOCKOUT` 15 min | |

## 6. Extension points

* **New API route**: add a function in `api.py` and a `route(...)` entry; put any access decision in
  `service.py` (never in the route).
* **New record type**: add it to `RECORD_TYPES` and to the `CHECK` constraint (requires a migration
  for existing databases; implement in `Clinquiry.migrate`).
* **New portal tab**: add an entry to `procedures.TABS`; the template iterates over it.
* **Identity provider / SSO**: replace `procedures.ver_log` and session creation; keep
  `resolve_session` semantics.
* **Storage**: `SQLiteStore.connect` is the single connection point; a different engine needs a
  new store class with the same methods.
* **Shared core**: changes to `core.py` must be made identically in all four repositories.

## 7. Build, test, scan

```bash
python -m pip install --require-hashes -r requirements/dev-requirements.txt
ruff check .
python -m pytest              # pythonpath=src is set in pyproject
scripts/scan.sh               # GITLEAKS=..., OSV_SCANNER=..., SYFT=... may point at binaries
scripts/lock.sh               # regenerate hashed locks with uv
```

Tests (`tests/`): `test_core.py` (parsers, token hashing, connection closing, TLS refusal),
`test_service.py` (access control, audit, validation, demo data), `test_api.py` (HTTP auth, roles,
IDOR, status codes, body cap, actor spoofing), `test_portal.py` (login, CSRF, lockout, IDOR, XSS
escaping, server-side logout, cookie flags), `test_cli.py`.

## 8. Rust workspace

The Rust port is `rust/` (`clinquiry` crate). Python sources under `src/` and `tests/` stay unchanged.

| Area | Crate / module |
|---|---|
| HTTP API | `axum` + `tokio` + `tower-http` (`src/api.rs`) |
| Portal | `minijinja` templates in `rust/clinquiry/templates` |
| SQLite | `sqlx` (same schema as Python) |
| Passwords | `scrypt` compatible with `hashlib.scrypt` |
| CLI | `clap` |
| AI (optional) | `--features ai`, env kill switch, MCP + web chat |

Parity: `python rust/parity/check.py --check`. Frozen `source_commit` is recorded in `docs/PARITY_REPORT.md`.

The Rust crate declares `license = "Apache-2.0"` in `Cargo.toml`. The repository `LICENSE` file is unchanged.

## 9. Portal look

The portal presentation was modernized without changing routes or behaviour; see [WEB_UI.md](WEB_UI.md).
UI tests: `test_portal_look.py`.
