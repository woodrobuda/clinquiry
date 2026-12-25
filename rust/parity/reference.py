# Copyright 2026 Roy Woods
"""Frozen Python reference for cross-language parity. Synthetic data only."""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from clinquiry.passwords import verify_password  # noqa: E402
from clinquiry.portal import procedures as proc  # noqa: E402
from clinquiry.service import Clinquiry  # noqa: E402

SOURCE_COMMIT = "3fc18c3ff026d8d8ca74a9dc9151c37e30b1828d"
PYTHON_PATHS = ("src", "tests")
TIME_KEYS = {"created_at", "updated_at", "granted_at", "added_at", "locked_until", "last_seen_at"}
SCRYPT_VECTOR = "scrypt$16384$8$1$AAECAwQFBgcICQoLDA0ODw==$XoAkckypRdvpQKRRfAee3L6RGGsH2bh4lASTCfOrHuQ="


def strip_times(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: strip_times(v) for k, v in value.items() if k not in TIME_KEYS}
    if isinstance(value, list):
        return [strip_times(v) for v in value]
    return value


def seed(db_path: Path) -> Clinquiry:
    store = Clinquiry(db_path)
    store.create_user("admin1", "Admin One", "admin")
    store.create_user("prov1", "Provider One", "provider")
    store.create_user("prov2", "Provider Two", "provider")
    p1 = store.create_patient({"mrn": "T-1", "first_name": "Avery", "last_name": "Example"}, "admin1")
    p2 = store.create_patient({"mrn": "T-2", "first_name": "Blake", "last_name": "Sample"}, "admin1")
    uid = store.user_by_username("prov1")["user_id"]
    store.set_viewable(uid, p1["patient_id"], True, "admin1")
    store.update_patient_list(uid, p1["patient_id"], True, "prov1")
    store.add_record(
        p1["patient_id"],
        {"record_type": "lab", "occurred_at": "2026-02-01T09:20:00+00:00", "title": "Synthetic panel",
         "payload": {"result": "synthetic"}},
        "admin1",
    )
    store.add_appointment(
        {"patient_id": p1["patient_id"], "provider_user_id": uid, "starts_at": "2026-12-03T09:00:00+00:00",
         "summary": "Synthetic visit"},
        "admin1",
    )
    store.add_appointment(
        {"patient_id": p2["patient_id"], "starts_at": "2026-12-03T10:00:00+00:00", "summary": "Hidden visit"},
        "admin1",
    )
    return store


def dump(store: Clinquiry) -> dict[str, Any]:
    hidden = False
    try:
        store.patient_profile(2, "prov1")
    except LookupError:
        hidden = True
    return {
        "scrypt_ok": verify_password("correct-horse-battery", SCRYPT_VECTOR),
        "scrypt_bad": verify_password("wrong-password-12", SCRYPT_VECTOR),
        "admin_search": strip_times(store.search_patients("admin1")),
        "prov_search": strip_times(store.search_patients("prov1")),
        "get_user_name": proc.get_user_name(store, "prov1"),
        "avaiblelist": strip_times(proc.avaiblelist(store, "prov1")),
        "filteredlist": strip_times(proc.filteredlist(store, "prov1", "Ex")),
        "appointmentlist": strip_times(proc.appointmentlist(store, "prov1", "2026-12-03")),
        "getdemographics": strip_times(proc.getdemographics(store, "prov1", 1)),
        "get_patient_name": proc.get_patient_name(store, "prov1", 1),
        "get_patient_info": strip_times(proc.get_patient_info(store, "prov1", 1, "laboratory")),
        "idor_hidden": hidden,
        "records": strip_times(store.list_records(1, "prov1", "lab")),
    }


def write_fixture(db_path: Path) -> dict[str, Any]:
    if db_path.exists():
        db_path.unlink()
    store = seed(db_path)
    return dump(store)


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate frozen Python parity outputs")
    parser.add_argument("--database", help="SQLite path to create")
    parser.add_argument("--write-golden", action="store_true")
    args = parser.parse_args()
    tmp: tempfile.TemporaryDirectory[str] | None = None
    if args.database:
        db_path = Path(args.database)
    else:
        tmp = tempfile.TemporaryDirectory()
        db_path = Path(tmp.name) / "parity.sqlite3"
    payload = write_fixture(db_path)
    text = json.dumps(payload, indent=2, sort_keys=True)
    if args.write_golden:
        golden = Path(__file__).resolve().parent / "golden" / "outputs.json"
        golden.parent.mkdir(parents=True, exist_ok=True)
        golden.write_text(text + "\n", encoding="utf-8")
        fixture = Path(__file__).resolve().parent / "golden" / "fixture.sqlite3"
        fixture.write_bytes(db_path.read_bytes())
        meta = {
            "source_commit": SOURCE_COMMIT,
            "python_paths": list(PYTHON_PATHS),
            "synthetic_only": True,
        }
        (Path(__file__).resolve().parent / "golden" / "MANIFEST.json").write_text(
            json.dumps(meta, indent=2) + "\n", encoding="utf-8"
        )
    else:
        print(text)
    if tmp is not None:
        tmp.cleanup()
    # Touch sqlite3 so a missing stdlib would fail loudly in CI.
    sqlite3.connect(":memory:").close()
    os.environ.setdefault("CLINQUIRY_PARITY", "1")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
