# Clinquiry provider portal user manual

Copyright 2026 Roy Woods. Research and non-clinical use only. Synthetic data only.

> All names, record numbers, messages and other values in this manual and its screenshots are synthetic examples generated for demonstration. They do not describe real people.

This manual covers the provider portal first, then (appendix) the API and command-line reference.

The Python implementation remains the reference. A Rust port lives under `rust/` and follows the same portal page-flow, stored-procedure column lists and scrypt password hashes. Role and workflow use cases below apply to both implementations.

## Contents

1. Getting started and sign-in
2. Navigation
3. Role-based use cases
4. Workflow use cases
5. Errors and troubleshooting
6. Security and privacy
7. AI kill switch
8. Glossary
9. Appendix: API, command line and administration reference

## 1. Getting started and sign-in

The Clinquiry provider portal is a read-only web view of patients, appointments and clinical records for
signed-in Clinquiry users. This release modernizes its look only: every page, address and behaviour is the same
as before (see *Before and after* below).

Your administrator creates your account and starts the portal:

```bash
python -m clinquiry create-user --username drsample --display-name "Dr Sample" --generate-password   # shown once
export CLINQUIRY_PORTAL_SECRET_KEY_FILE=/path/outside/repo/portal.key
python -m clinquiry serve-portal --tls-cert cert.pem --tls-key key.pem
```

1. Open the portal address your administrator gives you.
2. Enter your **user name** and **password** and choose **Log in**. After 5 failed attempts the account is
   locked for 15 minutes. **Help with logging in** explains what to do if you cannot sign in.
3. A welcome page confirms the sign-in; then use **Home**.
4. Choose **Log out** in the top bar when you finish. Sessions end after 30 minutes idle or 8 hours.

![Figure: Log-in page](images/ui/after-01-login.png)

![Figure: Help with logging in](images/ui/after-01b-login-help.png)

## 2. Navigation

The top bar shows **Home**, **Available patients**, **My list**, **Appointments**, **Find patient** and **Help**; the current page is highlighted. Your user name (links to **Me**, your account details) and **Log out** are on the right. A banner reminds you the portal is for research use with synthetic data. Pages adapt to narrow screens and follow your system's light or dark setting; press Tab once to reveal **Skip to content**.

| Menu item | What it shows | Who sees it |
|---|---|---|
| Home | Today's appointments and your available patients | provider, admin |
| Available patients | Every patient you may open | provider, admin |
| My list | Your personal working list, filterable by last-name prefix | provider, admin |
| Appointments | Your appointments, optionally for one date | provider, admin |
| Find patient | Search your viewable patients by first and last name | provider, admin |
| Patient | Tabs: Demographics, Provider Care, Laboratory, Procedures, Imaging, Extramural, Correspondence | provider, admin (viewable patients) |
| Me | Your account details | provider, admin |
| Help | How to use the portal | everyone |

![Figure: Help page](images/ui/after-11-help.png)

## 3. Role-based use cases

Roles are assigned outside the UI by an administrator. The UI enforces the same rules as the API on the server: hidden menu items are a convenience, not the protection.

| Action | provider | admin |
|---|---|---|
| Open patients | viewable only | all |
| Search, lists, appointments | own scope | all |
| Change records in the portal | no | no |
| Grant visibility, manage users | no (CLI/API admin) | CLI/API |

### Provider

**Can see**

- Only patients an administrator has made *viewable* for you
- Your appointments and personal list

**Can do**

- Search and open viewable patients' demographics and record tabs (every opening is audited)

**Denied**

- Patients not viewable for you: they show **Not found**, exactly like a patient that does not exist
- Changing data: the portal is read-only (changes go through the JSON API with a write token)
- User and visibility management (administrator command line or API)

![Figure: A patient that is not viewable shows Not found](images/ui/after-12-not-permitted-patient.png)

### Administrator

**Can see**

- All patients

**Can do**

- Everything a provider can do, for every patient

**Denied**

- Changing data from the portal (read-only); user management is on the command line and API

## 4. Workflow use cases

Each workflow below is an end-to-end example with synthetic data. Screenshots were taken from a local demo of this branch.

### Provider prepares for a patient visit

*Who:* a provider (demo-provider)

1. Sign in. **Home** lists today's appointments and your available patients.

![Figure: Home](images/ui/after-02-home.png)

2. Choose **Appointments** and a date to see that day's schedule.

![Figure: Appointments for a date](images/ui/after-07-appointments.png)

3. Choose **Find patient**, type part of the last name (here *De*) and choose **Search**.

![Figure: Find patient](images/ui/after-08-find-patient.png)

4. Open the patient. **Demographics** shows name, birth date, contact details, caution flags and adverse reactions.

![Figure: Patient demographics](images/ui/after-04-patient-demographics.png)

5. Use the tabs for **Provider Care**, **Laboratory** and the other record types. Each tab lists that type's records with date and title.

![Figure: Laboratory tab](images/ui/after-05-patient-laboratory.png)

![Figure: Provider Care tab](images/ui/after-06-patient-provider-care.png)

### Provider works from a personal list

*Who:* a provider

1. Choose **My list** and filter by last-name prefix to narrow your working list.

![Figure: My list](images/ui/after-09-my-list.png)

2. Choose **Available patients** for everyone you may open.

![Figure: Available patients](images/ui/after-03-available-patients.png)

3. Choose your user name to see **Me** (account details).

![Figure: Me](images/ui/after-10-me.png)

### Before and after

The modernized look keeps every page, link and form; only the presentation changed (shared design system, cards, readable tables, visible focus, dark mode).

![Figure: Before: Home](images/ui/before-02-home.png)

![Figure: After: Home](images/ui/after-02-home.png)

![Figure: Before: Patient demographics](images/ui/before-04-patient-demographics.png)

![Figure: After: Patient demographics](images/ui/after-04-patient-demographics.png)

![Figure: Before: Find patient](images/ui/before-08-find-patient.png)

![Figure: After: Find patient](images/ui/after-08-find-patient.png)

![Figure: After: patient demographics in dark mode](images/ui/after-04-patient-demographics-dark.png)

## 5. Errors and troubleshooting

| What you see | What it means and what to do |
|---|---|
| "Login failed. Check your user name and password." | Wrong user name or password, or the account is locked for 15 minutes after 5 failures. Wait, or ask an administrator to reset your password. |
| You are sent back to the log-in page | Your session ended (30 minutes idle, 8 hours, log-out, or a password reset). Log in again. |
| "Not found." for a patient | The patient does not exist or has not been made viewable for you. Ask an administrator to grant visibility. |
| "CSRF token missing or invalid" (400) | The log-in or log-out form expired. Reload the page and try again. |
| "Not permitted." (403) | Your account cannot use this page. |

## 6. Security and privacy

* Sign-in uses your Clinquiry user name and password; passwords are stored only as salted scrypt hashes, and
  repeated failures lock the account.
* Sessions are stored on the server; the browser cookie is signed, `HttpOnly` and `SameSite=Strict`, and `Secure` unless the
  administrator explicitly allows plain HTTP for loopback testing.
* Forms carry an anti-forgery (CSRF) token. Pages use no JavaScript; the Content Security Policy only allows
  the portal's own stylesheet and blocks framing.
* Every value shown is escaped, and every patient page you open is written to the audit log under your user
  name. SSNs are not stored or shown.

## 7. AI kill switch

The web UI does not use AI. It never imports or calls the optional AI access layer, and it works the same whether AI access is enabled or disabled. The AI kill switch is unchanged: AI access is **off unless `REPO_AI_ENABLED=1`**, and **`REPO_AI_DISABLED=1` always turns it off**, even when a model URL, model name or API key is configured. With AI disabled, every page and workflow in this manual works exactly as described. See [AI_ACCESS.md](AI_ACCESS.md).

## 8. Glossary

| Term | Meaning |
|---|---|
| MRN | Medical record number; demo MRNs start with `DEMO-` |
| Viewable | A patient an administrator has made visible to a provider |
| My list | A provider's personal working list (a subset of viewable patients) |
| Record | A dated clinical entry of one of 15 types, shown on the patient tabs |
| Caution flags | Numeric safety flags recorded for the patient |

## 9. Appendix: API, command line and administration reference

This appendix is the reference manual for the service behind the web UI.

Copyright 2026 Roy Woods. Licensed under the Apache License, Version 2.0. Research and non-clinical use only; synthetic data only.

### 1. Concepts

* **Patient** — a demographic record identified by an MRN. Demo MRNs start with `DEMO-`.
* **Record** — a dated clinical entry of one of 15 types: `allergy`, `immunization`, `history`,
  `service_history`, `device`, `problem`, `diet`, `procedure`, `lab`, `micro_lab`, `note`, `vital`,
  `extramural`, `imaging`, `correspondence`. The payload is a JSON object (max 64 KiB).
* **User** — a Clinquiry account with role `provider` or `admin`. Admins see all patients; providers see
  only patients an admin has made *viewable* for them.
* **Patient list** — a provider's personal working list (subset of their viewable patients).
* **Token** — a bearer credential for the JSON API, bound to an actor (a Clinquiry username) and an API
  role: `read` (GET only), `write` (also POST data), `admin` (also user and visibility management).
  The effective permission is the *intersection* of the token role and the user's Clinquiry role.

### 2. Installation

Python 3.10+.

```bash
python -m venv .venv && . .venv/bin/activate
python -m pip install --require-hashes -r requirements/runtime-requirements.txt   # Flask for the portal
export PYTHONPATH=src            # or: python -m pip install --no-deps .
```

The database path defaults to `clinquiry.sqlite3`; override with `--database PATH` or `CLINQUIRY_DATABASE`.
Put the database on encrypted storage: Clinquiry does not encrypt SQLite files.

### 3. Administration (CLI)

| Task | Command |
|---|---|
| Create the first admin | `python -m clinquiry create-user --username admin1 --role admin` |
| Create a provider with a generated portal password | `python -m clinquiry create-user --username drsample --display-name "Dr Sample" --generate-password` |
| Set/reset a password (also ends that user's sessions) | `python -m clinquiry set-password --username drsample --prompt-password` |
| Grant / revoke patient visibility | `python -m clinquiry grant --username drsample --patient-id 3 [--revoke]` |
| Load synthetic demo data | `python -m clinquiry seed-demo --admin admin1` |
| Issue an API token (printed once) | `python -m clinquiry create-token --actor admin1 --role admin` |
| List / revoke tokens | `python -m clinquiry list-tokens`, `python -m clinquiry revoke-token 4` |

Passwords must be 12–256 characters. `--password-stdin` reads one line from standard input for
scripting. Generated passwords and tokens are shown once and never stored in plaintext.

### 4. Running the JSON API

```bash
python -m clinquiry serve                                   # 127.0.0.1:8083
python -m clinquiry serve --host 0.0.0.0 --tls-cert cert.pem --tls-key key.pem
python -m clinquiry serve --host 0.0.0.0 --behind-tls-proxy # only behind a trusted TLS terminator
```

Send `Authorization: Bearer <token>`. `GET /health` is public.

```bash
TOKEN=...   # from create-token
curl -s -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:8083/patients?last_name=Example"
curl -s -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"record_type":"lab","occurred_at":"2026-02-01T09:20:00Z","title":"Synthetic panel","payload":{"result":"synthetic"}}' \
  http://127.0.0.1:8083/patients/1/records
```

#### Endpoints

| Method | Path | Min token role | Notes |
|---|---|---|---|
| GET | `/health` | none | liveness |
| GET | `/patients?mrn=&first_name=&last_name=&limit=` | read | only viewable patients for providers |
| POST | `/patients` | write | Clinquiry admin user required |
| GET | `/patients/{id}` | read | 404 if not viewable |
| POST | `/patients/{id}/safety` | write | `caution_bits` (int ≥ 0) and/or `adverse_reactions` |
| GET/POST | `/patients/{id}/records` | read/write | `?type=&limit=` |
| GET/POST | `/patients/{id}/images` | read/write | `image_url` must be absolute `https://` |
| GET | `/search/records?q=&type=&limit=` | read | scoped to viewable patients |
| GET/POST | `/appointments` | read/write | `?patient_id=&date=YYYY-MM-DD&limit=`; body `patient_id`, `starts_at`, optional `provider_user_id`, `status` |
| POST | `/users` | admin | `username`, `display_name`, `role` |
| GET | `/users/{id}/patients?viewable=true|false` | read | own lists, or any for admins |
| POST | `/users/{id}/patients` | write | `{"patient_id": n, "action": "add"|"remove"}` |
| POST | `/users/{id}/patients/{pid}/viewable` | admin | `{"viewable": true|false}` (strict boolean) |
| POST | `/demo/seed` | admin | synthetic data |
| GET | `/audit?entity_type=&entity_id=&limit=` | admin | audit events |

Status codes: 200/201 success, 400 invalid input, 401 missing/invalid token, 403 role not
sufficient, 404 unknown or not visible, 405 wrong method, 409 conflict (e.g. duplicate MRN),
413 body over 1 MiB, 500 unexpected error (details only in server log).

### 5. Provider portal

```bash
export CLINQUIRY_PORTAL_SECRET_KEY_FILE=/path/outside/repo/portal.key   # >= 32 random characters
python -m clinquiry serve-portal --tls-cert cert.pem --tls-key key.pem --host 0.0.0.0
```

`serve-portal` uses Flask's built-in server, suitable for evaluation. For anything else run
`clinquiry.wsgi:app` under a WSGI server behind a TLS proxy. `--insecure-cookies` allows the session
cookie over plain HTTP and is for loopback testing only.

Pages (all require sign-in except log-in and help):

| Page | What it shows |
|---|---|
| Log in | user name + password; 5 failures lock the account for 15 minutes |
| Welcome | confirmation after sign-in |
| Home | today's appointments for you and your available patients |
| Available patients | every patient you may open |
| My list | your personal list, filterable by last-name prefix |
| Appointments | your appointments, optionally for one date |
| Find patient | search your viewable patients by first/last name |
| Patient | tabs: Demographics, Provider care, Laboratory, Procedures, Imaging, Extramural, Correspondence |
| Me | your account details |
| Log out | ends the server-side session |

Sessions expire after 30 minutes idle or 8 hours. Every patient page you open is written to the
audit log under your user name. SSNs are not stored or shown.

### 6. Docker (evaluation)

```bash
docker compose up --build -d
docker compose exec clinquiry python -m clinquiry --database /data/clinquiry.sqlite3 create-user --username admin1 --role admin
docker compose exec clinquiry python -m clinquiry --database /data/clinquiry.sqlite3 create-token --actor admin1 --role admin
```

The container serves the API on plain HTTP inside the container and is published to
`127.0.0.1:8083` only; put a TLS proxy in front for any other access. (Docker builds were not
executed in the build environment; see docs/SECURITY_ANALYSIS.md.)

### 7. Troubleshooting

* `403 authenticated actor is not an active Clinquiry user` — create the token's actor with `create-user`.
* `404 Unknown patient id` for a patient that exists — the user has not been granted visibility.
* `binding beyond loopback requires ...` — supply TLS files or `--behind-tls-proxy`.

---

### 8. Rust port (same workflows)

```bash
cd rust
cargo build --release
./target/release/clinquiry --database clinquiry.sqlite3 create-user --username admin1 --role admin
./target/release/clinquiry --database clinquiry.sqlite3 seed-demo --admin admin1
./target/release/clinquiry --database clinquiry.sqlite3 serve
export CLINQUIRY_PORTAL_SECRET_KEY_FILE=/path/outside/repo/portal.key
./target/release/clinquiry --database clinquiry.sqlite3 serve-portal --insecure-cookies
```

Optional advisory AI (off by default):

```bash
cargo build --release --features ai
export REPO_AI_ENABLED=1
./target/release/clinquiry --database clinquiry.sqlite3 ai web
```

`REPO_AI_DISABLED=1` always turns AI off. The assistant is read-only: it can summarise inquiry results, explain the current portal page, and draft a summary for physician review. A person must approve any change.

---

Copyright 2026 Roy Woods. Synthetic example data only.
