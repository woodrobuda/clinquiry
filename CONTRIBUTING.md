# Contributing to clinquiry

Copyright 2026 Roy Woods. Licensed under the Apache License, Version 2.0 (see [LICENSE](LICENSE)).

Contributions are welcome under the Apache License, Version 2.0. By submitting a pull request, you
agree that your contribution is licensed under the same Apache-2.0 terms as the project.

## Rules for changes

1. **Synthetic data only.** Never commit real patient or personal data, database files, or real
   identifiers.
2. **Never commit secrets.** Tokens, passwords, and keys are generated at run time and supplied
   through environment variables or files outside the repository.
3. **Keep `docs/` current:** update the user manual, developer spec, requirements, and security
   analysis with every behaviour change, and add a CHANGELOG entry.
4. **Run the full local gate before committing:**

   ```bash
   python -m pip install --require-hashes -r requirements/dev-requirements.txt
   ruff check .
   pytest
   cargo fmt --manifest-path rust/Cargo.toml --all --check
   cargo clippy --manifest-path rust/Cargo.toml --features ai --all-targets -- -D warnings
   cargo test --manifest-path rust/Cargo.toml --features ai
   PYTHONPATH=src python rust/parity/check.py --check
   ```
5. Dependencies change only by editing `pyproject.toml` / `rust/Cargo.toml` and regenerating the
   hashed locks.
6. GitHub Actions must stay pinned to full commit SHAs with least-privilege permissions.
