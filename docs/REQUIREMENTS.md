# Clinquiry requirements

Copyright 2026 Roy Woods. Licensed under the Apache License, Version 2.0. Status column reflects commit-time state.

## Functional

| ID | Requirement | Source | Status | Verified by |
|---|---|---|---|---|
| F-1 | Search patients by MRN, first and last name | A, D | done | test_service, test_api |
| F-2 | Read patient profile with caution bits and adverse reactions | A, D | done | test_api |
| F-3 | Record CRUD (create/list) for 15 record types with JSON payloads | A, D | done | test_api |
| F-4 | Record text search | A | done | test_service |
| F-5 | Appointments by patient, date and provider | A, C | done | test_service, test_portal |
| F-6 | Per-user patient lists and viewability | A, D | done | test_service |
| F-7 | Image URL references | A, D | done | test_service |
| F-8 | Provider portal login/logout | C login_S | done | test_portal |
| F-9 | Available-patient list | C main_S, AvialPatientList_S | done | test_portal |
| F-10 | Provider appointment list | C AppointmentList_S, control_buttons_S | done | test_portal |
| F-11 | Requested-patient filtered list | C Reqbyprovider_S | done | test_portal |
| F-12 | Patient info with 7 tabs | C PatientInfo_S | done | test_portal |
| F-13 | Patient query by name | C queryselect_S/querymiddle_S | done | test_portal |
| F-14 | Signed-in provider identity page | C doc_id_S | done | test_portal |
| F-15 | Synthetic demo data generator | A | done | test_service, test_cli |
| F-16 | Update demographics | D | not started | — |
| F-17 | Coded master tables, CDR importer, print/configurable buttons | D | out of scope | — |
| F-18 | Custom query builder | D | dropped (SQL injection by design, D-1) | — |

## Security and privacy

| ID | Requirement | Status | Verified by |
|---|---|---|---|
| S-1 | Every API call authenticated with a per-actor token; tokens stored hashed | done | test_core, test_api |
| S-2 | Per-user patient visibility enforced in API and portal (no IDOR) | done | test_api, test_portal |
| S-3 | Audit actor from authentication, not client headers; reads audited | done | test_api, test_service |
| S-4 | Strict boolean parsing | done | test_core, test_api |
| S-5 | No connection leaks | done | test_core (ResourceWarning treated as error) |
| S-6 | Body size cap, timeouts, input length/control-char limits | done | test_api, test_core |
| S-7 | TLS ≥ 1.2 option; plain HTTP beyond loopback refused | done | test_core, test_cli |
| S-8 | Portal: hashed passwords, lockout, server-side sessions, CSRF, autoescape, CSP, secure cookies | done | test_portal |
| S-9 | No SSN stored or displayed | done | schema review |
| S-10 | No hard-coded credentials; secrets from env/files | done | gitleaks, semgrep, review |
| S-11 | Encryption at rest | not provided (deployment responsibility) | — |
| S-12 | Rate limiting for API | not provided | — |

## Non-functional

| ID | Requirement | Status |
|---|---|---|
| N-1 | Python 3.10–3.13 | CI matrix 3.10/3.12/3.13; local 3.13 |
| N-2 | Hashed, pinned dependency locks | done (`requirements/*-requirements.txt`) |
| N-3 | CI: tests, Ruff, Gitleaks, Semgrep, OSV, SBOM; SHA-pinned actions; read-only token | done |
| N-4 | Synthetic data only; no legacy fixtures | done |
| N-5 | Research and non-clinical use only | documented |
