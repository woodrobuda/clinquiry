# Security policy

Copyright 2026 Roy Woods. Licensed under the Apache License, Version 2.0.
**Non-clinical / research use only — not a medical device; synthetic data only.**

## Reporting

Report suspected vulnerabilities privately to the owner, Roy Woods (Woodrobuda@gmail.com), or via
GitHub private vulnerability reporting. Do not open public issues for undisclosed vulnerabilities
and never include real patient or personal identity data in a report.

## Supported versions

Only the latest commit on the default branch is maintained.

## Security posture (summary)

* Per-user access control enforced across both the JSON API and provider portal.
* Per-actor bearer tokens (SHA-256 digests); scrypt password hashing for portal sessions.
* Audit actor is taken from the authenticated credential; reads are audited.
* Request bodies capped; socket timeouts; strict input validation; CSRF protection on portal forms.
* Non-loopback binding requires TLS or an explicit trusted-proxy flag.
* SQLite data at rest is **not** encrypted by this software; use encrypted storage.

Full findings, fixes, and residual risks: [docs/SECURITY_ANALYSIS.md](docs/SECURITY_ANALYSIS.md).
