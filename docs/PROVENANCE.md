# Provenance and Licensing

Copyright 2026 Roy Woods. Licensed under the Apache License, Version 2.0 (see [LICENSE](../LICENSE) and [NOTICE](../NOTICE)).

**Non-clinical / research use only.** This software is not a medical device and is intended solely
for research, educational, and non-clinical evaluation using synthetic data. Do not use it with
real patient data or protected health information (PHI).

## Origin

Clinquiry is an independent, clean-room Python and Rust implementation of a provider information
exchange JSON API and server-rendered provider portal backed by SQLite, with per-user patient
access control, hashed bearer tokens, scrypt password hashing, read auditing, and an optional
read-only AI advisory layer.

* **Synthetic data only:** All tests, parity fixtures, and demo data (`clinquiry/demo.py`) use
  invented synthetic records (`DEMO-` MRNs, state `ZZ`, `555-01xx` phones). No real patient
  records or legacy data extracts are included.
* **Third-party components:** Dependencies are listed in [THIRD_PARTY_NOTICES](../THIRD_PARTY_NOTICES)
  and the lockfiles under `requirements/` and `rust/Cargo.lock`.
