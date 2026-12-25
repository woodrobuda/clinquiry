"""Clinquiry data service: patients, clinical records, appointments, users and access control.

Derived from the clinquiry prototype (ZIP A), hardened per the 2026-11-13 evaluation:
per-user access control is enforced on every patient read/write (A-1), the audit actor is
the authenticated principal and reads are audited (A-2), booleans are parsed strictly (A-3),
connections are always closed (A-4), and record search is a single query (A-12).
"""
from __future__ import annotations

import json
import sqlite3
from datetime import date, datetime
from typing import Any
from urllib.parse import urlparse

from .core import (
    ACTOR_RE,
    BadRequest,
    Forbidden,
    NotFound,
    SQLiteStore,
    parse_int,
    parse_text,
    utc_now,
)
from .passwords import hash_password

RECORD_TYPES = frozenset({
    "allergy", "immunization", "history", "service_history", "device", "problem",
    "diet", "procedure", "lab", "micro_lab", "note", "vital", "extramural",
    "imaging", "correspondence",
})
USER_ROLES = frozenset({"provider", "admin"})
APPOINTMENT_STATUSES = frozenset({"scheduled", "arrived", "completed", "cancelled", "no-show"})
PATIENT_FIELDS = ("mrn", "first_name", "middle_name", "last_name", "suffix", "birth_date", "sex",
                  "language", "address", "city", "state", "postal_code", "phone")

SCHEMA = """
CREATE TABLE IF NOT EXISTS patients (
    patient_id INTEGER PRIMARY KEY AUTOINCREMENT,
    mrn TEXT NOT NULL UNIQUE, first_name TEXT NOT NULL, middle_name TEXT NOT NULL DEFAULT '',
    last_name TEXT NOT NULL, suffix TEXT NOT NULL DEFAULT '', birth_date TEXT,
    sex TEXT NOT NULL DEFAULT '', language TEXT NOT NULL DEFAULT '',
    address TEXT NOT NULL DEFAULT '', city TEXT NOT NULL DEFAULT '', state TEXT NOT NULL DEFAULT '',
    postal_code TEXT NOT NULL DEFAULT '', phone TEXT NOT NULL DEFAULT '',
    caution_bits INTEGER NOT NULL DEFAULT 0,
    adverse_reactions TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_patients_name ON patients(last_name, first_name);
CREATE TABLE IF NOT EXISTS app_users (
    user_id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE, display_name TEXT NOT NULL DEFAULT '',
    role TEXT NOT NULL DEFAULT 'provider' CHECK(role IN ('provider','admin')),
    password_hash TEXT, active INTEGER NOT NULL DEFAULT 1,
    failed_logins INTEGER NOT NULL DEFAULT 0, locked_until TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS patient_lists (
    user_id INTEGER NOT NULL REFERENCES app_users(user_id) ON DELETE CASCADE,
    patient_id INTEGER NOT NULL REFERENCES patients(patient_id) ON DELETE CASCADE,
    added_at TEXT NOT NULL, PRIMARY KEY(user_id, patient_id)
);
CREATE TABLE IF NOT EXISTS patient_viewable (
    user_id INTEGER NOT NULL REFERENCES app_users(user_id) ON DELETE CASCADE,
    patient_id INTEGER NOT NULL REFERENCES patients(patient_id) ON DELETE CASCADE,
    granted_at TEXT NOT NULL, PRIMARY KEY(user_id, patient_id)
);
CREATE TABLE IF NOT EXISTS appointments (
    appointment_id INTEGER PRIMARY KEY AUTOINCREMENT,
    patient_id INTEGER NOT NULL REFERENCES patients(patient_id) ON DELETE CASCADE,
    provider_user_id INTEGER REFERENCES app_users(user_id),
    starts_at TEXT NOT NULL, appointment_type TEXT NOT NULL DEFAULT '',
    provider TEXT NOT NULL DEFAULT '', department TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'scheduled', summary TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_appointments_patient_date ON appointments(patient_id, starts_at);
CREATE INDEX IF NOT EXISTS ix_appointments_provider_date ON appointments(provider_user_id, starts_at);
CREATE TABLE IF NOT EXISTS patient_records (
    record_id INTEGER PRIMARY KEY AUTOINCREMENT,
    patient_id INTEGER NOT NULL REFERENCES patients(patient_id) ON DELETE CASCADE,
    record_type TEXT NOT NULL CHECK(record_type IN (
        'allergy','immunization','history','service_history','device','problem','diet',
        'procedure','lab','micro_lab','note','vital','extramural','imaging','correspondence')),
    occurred_at TEXT, title TEXT NOT NULL DEFAULT '', payload TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_records_patient_type_date ON patient_records(patient_id, record_type, occurred_at);
CREATE TABLE IF NOT EXISTS patient_images (
    image_id INTEGER PRIMARY KEY AUTOINCREMENT,
    patient_id INTEGER NOT NULL REFERENCES patients(patient_id) ON DELETE CASCADE,
    image_url TEXT NOT NULL, caption TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS portal_sessions (
    session_id TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES app_users(user_id) ON DELETE CASCADE,
    created_at TEXT NOT NULL, last_seen_at TEXT NOT NULL
);
"""


def _iso_datetime(value: Any, field: str) -> str:
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")).isoformat()
    except ValueError as exc:
        raise BadRequest(f"{field} must be an ISO-8601 date-time") from exc


def _iso_date(value: Any, field: str) -> str:
    try:
        return date.fromisoformat(str(value)).isoformat()
    except ValueError as exc:
        raise BadRequest(f"{field} must be an ISO-8601 date (YYYY-MM-DD)") from exc


class Clinquiry(SQLiteStore):
    """SQLite-backed patient directory, clinical record and appointment service."""

    schema = SCHEMA

    # -- users -------------------------------------------------------------------
    def create_user(self, username: str, display_name: str = "", role: str = "provider",
                    password: str | None = None, actor: str = "cli") -> dict[str, Any]:
        username = parse_text(username, "username", 64, required=True)
        if not ACTOR_RE.fullmatch(username):
            raise BadRequest("username must be 1-64 characters of A-Z a-z 0-9 . _ @ -")
        if role not in USER_ROLES:
            raise BadRequest("role must be provider or admin")
        hashed = hash_password(password) if password is not None else None
        with self.connect() as db:
            cur = db.execute(
                "INSERT INTO app_users(username,display_name,role,password_hash,created_at) VALUES(?,?,?,?,?)",
                (username, parse_text(display_name, "display_name", 120), role, hashed, utc_now()))
            self.audit(db, actor, "create_user", "user", cur.lastrowid, {"username": username, "role": role})
            return self._public_user(db, cur.lastrowid)

    def set_password(self, username: str, password: str, actor: str = "cli") -> None:
        with self.connect() as db:
            cur = db.execute("UPDATE app_users SET password_hash=?, failed_logins=0, locked_until=NULL "
                             "WHERE username=?", (hash_password(password), username))
            if not cur.rowcount:
                raise NotFound(f"unknown user {username}")
            db.execute("DELETE FROM portal_sessions WHERE user_id=(SELECT user_id FROM app_users WHERE username=?)",
                       (username,))
            self.audit(db, actor, "set_password", "user", username)

    @staticmethod
    def _public_user(db: sqlite3.Connection, user_id: int) -> dict[str, Any]:
        row = db.execute("SELECT user_id,username,display_name,role,active,created_at FROM app_users "
                         "WHERE user_id=?", (user_id,)).fetchone()
        if row is None:
            raise NotFound(f"Unknown user id {user_id}")
        return dict(row)

    def user_by_username(self, username: str) -> dict[str, Any] | None:
        with self.connect() as db:
            row = db.execute("SELECT * FROM app_users WHERE username=?", (username,)).fetchone()
        return None if row is None else dict(row)

    def _acting_user(self, db: sqlite3.Connection, actor: str) -> sqlite3.Row:
        row = db.execute("SELECT * FROM app_users WHERE username=? AND active=1", (actor,)).fetchone()
        if row is None:
            raise Forbidden("authenticated actor is not an active Clinquiry user")
        return row

    # -- access control ----------------------------------------------------------
    def is_admin(self, db: sqlite3.Connection, actor: str) -> bool:
        return self._acting_user(db, actor)["role"] == "admin"

    def can_view(self, db: sqlite3.Connection, actor: str, patient_id: int) -> bool:
        user = self._acting_user(db, actor)
        if user["role"] == "admin":
            return db.execute("SELECT 1 FROM patients WHERE patient_id=?", (patient_id,)).fetchone() is not None
        return db.execute("SELECT 1 FROM patient_viewable WHERE user_id=? AND patient_id=?",
                          (user["user_id"], patient_id)).fetchone() is not None

    def _require_view(self, db: sqlite3.Connection, actor: str, patient_id: int) -> dict[str, Any]:
        # Non-viewable and non-existent patients are indistinguishable (no existence oracle).
        if not self.can_view(db, actor, patient_id):
            raise NotFound(f"Unknown patient id {patient_id}")
        return dict(db.execute("SELECT * FROM patients WHERE patient_id=?", (patient_id,)).fetchone())

    def _require_admin(self, db: sqlite3.Connection, actor: str) -> None:
        if not self.is_admin(db, actor):
            raise Forbidden("Clinquiry admin user required")

    # -- patients ----------------------------------------------------------------
    def create_patient(self, data: dict[str, Any], actor: str) -> dict[str, Any]:
        extra = set(data) - set(PATIENT_FIELDS)
        if extra:
            raise BadRequest("Unsupported patient fields: " + ", ".join(sorted(extra)))
        values = {f: parse_text(data.get(f), f, 200) for f in PATIENT_FIELDS}
        for required in ("mrn", "first_name", "last_name"):
            if not values[required]:
                raise BadRequest("mrn, first_name, and last_name are required")
        values["birth_date"] = _iso_date(values["birth_date"], "birth_date") if values["birth_date"] else None
        stamp = utc_now()
        with self.connect() as db:
            self._require_admin(db, actor)
            cur = db.execute(
                "INSERT INTO patients(mrn,first_name,middle_name,last_name,suffix,birth_date,sex,language,"
                "address,city,state,postal_code,phone,created_at,updated_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (*(values[f] for f in PATIENT_FIELDS), stamp, stamp))
            self.audit(db, actor, "create_patient", "patient", cur.lastrowid)
            return dict(db.execute("SELECT * FROM patients WHERE patient_id=?", (cur.lastrowid,)).fetchone())

    def search_patients(self, actor: str, mrn: str = "", first_name: str = "", last_name: str = "",
                        limit: int = 50) -> list[dict[str, Any]]:
        limit = parse_int(limit, "limit", 1, 200)
        terms = [parse_text(v, k, 100) for k, v in (("mrn", mrn), ("first_name", first_name),
                                                     ("last_name", last_name))]
        with self.connect() as db:
            user = self._acting_user(db, actor)
            admin = 1 if user["role"] == "admin" else 0
            rows = db.execute(
                "SELECT p.* FROM patients p WHERE "
                "(?=1 OR EXISTS(SELECT 1 FROM patient_viewable v WHERE v.patient_id=p.patient_id AND v.user_id=?)) "
                "AND (?='' OR p.mrn LIKE ?) AND (?='' OR p.first_name LIKE ?) AND (?='' OR p.last_name LIKE ?) "
                "ORDER BY p.last_name, p.first_name LIMIT ?",
                (admin, user["user_id"], terms[0], f"%{terms[0]}%", terms[1], f"%{terms[1]}%",
                 terms[2], f"%{terms[2]}%", limit)).fetchall()
            self.audit(db, actor, "search_patients", "patient", None, {"results": len(rows)})
            return [dict(r) for r in rows]

    def patient_profile(self, patient_id: int, actor: str) -> dict[str, Any]:
        with self.connect() as db:
            patient = self._require_view(db, actor, patient_id)
            self.audit(db, actor, "read_patient", "patient", patient_id)
            return patient

    def update_safety(self, patient_id: int, actor: str, caution_bits: Any = None,
                      adverse_reactions: Any = None) -> dict[str, Any]:
        if caution_bits is None and adverse_reactions is None:
            raise BadRequest("provide caution_bits or adverse_reactions")
        with self.connect() as db:
            self._require_view(db, actor, patient_id)
            if caution_bits is not None:
                bits = parse_int(caution_bits, "caution_bits", 0, 2**31 - 1)
                db.execute("UPDATE patients SET caution_bits=?,updated_at=? WHERE patient_id=?",
                           (bits, utc_now(), patient_id))
            if adverse_reactions is not None:
                db.execute("UPDATE patients SET adverse_reactions=?,updated_at=? WHERE patient_id=?",
                           (parse_text(adverse_reactions, "adverse_reactions", 2000), utc_now(), patient_id))
            self.audit(db, actor, "update_safety", "patient", patient_id)
            return dict(db.execute("SELECT * FROM patients WHERE patient_id=?", (patient_id,)).fetchone())

    # -- lists & viewability -----------------------------------------------------
    def _user_scope(self, db: sqlite3.Connection, actor: str, user_id: int) -> None:
        acting = self._acting_user(db, actor)
        if acting["role"] != "admin" and acting["user_id"] != user_id:
            raise NotFound(f"Unknown user id {user_id}")
        self._public_user(db, user_id)

    def update_patient_list(self, user_id: int, patient_id: int, add: bool, actor: str) -> list[dict[str, Any]]:
        with self.connect() as db:
            self._user_scope(db, actor, user_id)
            self._require_view(db, actor, patient_id)
            if add:
                db.execute("INSERT OR IGNORE INTO patient_lists VALUES(?,?,?)", (user_id, patient_id, utc_now()))
            else:
                db.execute("DELETE FROM patient_lists WHERE user_id=? AND patient_id=?", (user_id, patient_id))
            self.audit(db, actor, "add_to_patient_list" if add else "remove_from_patient_list", "patient",
                       patient_id, {"user_id": user_id})
            return self._list(db, "patient_lists", user_id)

    def set_viewable(self, user_id: int, patient_id: int, viewable: bool, actor: str) -> list[dict[str, Any]]:
        with self.connect() as db:
            self._require_admin(db, actor)
            self._public_user(db, user_id)
            if db.execute("SELECT 1 FROM patients WHERE patient_id=?", (patient_id,)).fetchone() is None:
                raise NotFound(f"Unknown patient id {patient_id}")
            if viewable:
                db.execute("INSERT OR IGNORE INTO patient_viewable VALUES(?,?,?)", (user_id, patient_id, utc_now()))
            else:
                db.execute("DELETE FROM patient_viewable WHERE user_id=? AND patient_id=?", (user_id, patient_id))
                db.execute("DELETE FROM patient_lists WHERE user_id=? AND patient_id=?", (user_id, patient_id))
            self.audit(db, actor, "grant_view" if viewable else "revoke_view", "patient", patient_id,
                       {"user_id": user_id})
            return self._list(db, "patient_viewable", user_id)

    @staticmethod
    def _list(db: sqlite3.Connection, table: str, user_id: int) -> list[dict[str, Any]]:
        if table == "patient_viewable":
            sql = ("SELECT p.* FROM patients p JOIN patient_viewable x ON x.patient_id=p.patient_id "
                   "WHERE x.user_id=? ORDER BY p.last_name,p.first_name")
        else:
            # A list entry is only returned while the user can still view the patient.
            sql = ("SELECT p.* FROM patients p JOIN patient_lists x ON x.patient_id=p.patient_id "
                   "JOIN patient_viewable v ON v.patient_id=p.patient_id AND v.user_id=x.user_id "
                   "WHERE x.user_id=? ORDER BY p.last_name,p.first_name")
        return [dict(r) for r in db.execute(sql, (user_id,))]

    def list_user_patients(self, user_id: int, viewable: bool, actor: str) -> list[dict[str, Any]]:
        with self.connect() as db:
            self._user_scope(db, actor, user_id)
            rows = self._list(db, "patient_viewable" if viewable else "patient_lists", user_id)
            self.audit(db, actor, "read_patient_list", "user", user_id, {"viewable": viewable})
            return rows

    # -- records -----------------------------------------------------------------
    @staticmethod
    def _record_row(row: sqlite3.Row) -> dict[str, Any]:
        result = dict(row)
        result["payload"] = json.loads(result["payload"])
        return result

    def add_record(self, patient_id: int, data: dict[str, Any], actor: str) -> dict[str, Any]:
        record_type = data.get("record_type")
        if record_type not in RECORD_TYPES:
            raise BadRequest("unsupported record_type")
        payload = data.get("payload", {})
        if not isinstance(payload, dict):
            raise BadRequest("payload must be a JSON object")
        encoded = json.dumps(payload, sort_keys=True)
        if len(encoded) > 65536:
            raise BadRequest("payload exceeds 64 KiB")
        when = _iso_datetime(data["occurred_at"], "occurred_at") if data.get("occurred_at") else None
        with self.connect() as db:
            self._require_view(db, actor, patient_id)
            cur = db.execute(
                "INSERT INTO patient_records(patient_id,record_type,occurred_at,title,payload,created_at) "
                "VALUES(?,?,?,?,?,?)",
                (patient_id, record_type, when, parse_text(data.get("title"), "title", 200), encoded, utc_now()))
            self.audit(db, actor, "add_record", "patient", patient_id,
                       {"record_id": cur.lastrowid, "record_type": record_type})
            row = db.execute("SELECT * FROM patient_records WHERE record_id=?", (cur.lastrowid,)).fetchone()
            return self._record_row(row)

    def list_records(self, patient_id: int, actor: str, record_type: str | None = None,
                     limit: int = 500) -> list[dict[str, Any]]:
        limit = parse_int(limit, "limit", 1, 1000)
        types = sorted(RECORD_TYPES) if not record_type else [record_type]
        for kind in types:
            if kind not in RECORD_TYPES:
                raise BadRequest("unsupported record_type")
        return self.records_of_types(patient_id, actor, types, limit, action="read_records")

    def records_of_types(self, patient_id: int, actor: str, types: list[str], limit: int = 500,
                         action: str = "read_records") -> list[dict[str, Any]]:
        sql = ("SELECT * FROM patient_records WHERE patient_id=? "
               "AND record_type IN (SELECT value FROM json_each(?)) "
               "ORDER BY occurred_at DESC, record_id DESC LIMIT ?")
        with self.connect() as db:
            self._require_view(db, actor, patient_id)
            rows = [self._record_row(r) for r in db.execute(sql, (patient_id, json.dumps(types), limit))]
            self.audit(db, actor, action, "patient", patient_id, {"types": types, "results": len(rows)})
            return rows

    def search_records(self, query: str, actor: str, record_type: str | None = None,
                       limit: int = 100) -> list[dict[str, Any]]:
        query = parse_text(query, "q", 200, required=True)
        if record_type and record_type not in RECORD_TYPES:
            raise BadRequest("unsupported record_type")
        limit = parse_int(limit, "limit", 1, 500)
        pattern = f"%{query}%"
        with self.connect() as db:
            user = self._acting_user(db, actor)
            admin = 1 if user["role"] == "admin" else 0
            rows = db.execute(
                "SELECT r.* FROM patient_records r JOIN patients p ON p.patient_id=r.patient_id WHERE "
                "(?=1 OR EXISTS(SELECT 1 FROM patient_viewable v WHERE v.patient_id=p.patient_id AND v.user_id=?)) "
                "AND (r.title LIKE ? OR r.payload LIKE ? OR p.mrn LIKE ? OR p.first_name LIKE ? OR p.last_name LIKE ?) "
                "AND (? = '' OR r.record_type = ?) ORDER BY r.occurred_at DESC, r.record_id DESC LIMIT ?",
                (admin, user["user_id"], pattern, pattern, pattern, pattern, pattern,
                 record_type or "", record_type or "", limit)).fetchall()
            self.audit(db, actor, "search_records", "patient", None, {"results": len(rows)})
            return [self._record_row(r) for r in rows]

    # -- appointments ------------------------------------------------------------
    def add_appointment(self, data: dict[str, Any], actor: str) -> dict[str, Any]:
        patient_id = parse_int(data.get("patient_id"), "patient_id", 1)
        if not data.get("starts_at"):
            raise BadRequest("starts_at is required")
        starts = _iso_datetime(data["starts_at"], "starts_at")
        status = parse_text(data.get("status") or "scheduled", "status", 20)
        if status not in APPOINTMENT_STATUSES:
            raise BadRequest("unsupported appointment status")
        provider_user_id = data.get("provider_user_id")
        with self.connect() as db:
            self._require_view(db, actor, patient_id)
            if provider_user_id is not None:
                provider_user_id = parse_int(provider_user_id, "provider_user_id", 1)
                self._public_user(db, provider_user_id)
            cur = db.execute(
                "INSERT INTO appointments(patient_id,provider_user_id,starts_at,appointment_type,provider,department,"
                "status,summary,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
                (patient_id, provider_user_id, starts, parse_text(data.get("appointment_type"), "appointment_type", 80),
                 parse_text(data.get("provider"), "provider", 120),
                 parse_text(data.get("department"), "department", 120),
                 status, parse_text(data.get("summary"), "summary", 2000), utc_now()))
            self.audit(db, actor, "add_appointment", "patient", patient_id, {"appointment_id": cur.lastrowid})
            return dict(db.execute("SELECT * FROM appointments WHERE appointment_id=?", (cur.lastrowid,)).fetchone())

    def list_appointments(self, actor: str, patient_id: int | None = None, on_date: str | None = None,
                          limit: int = 500) -> list[dict[str, Any]]:
        limit = parse_int(limit, "limit", 1, 1000)
        day = _iso_date(on_date, "date") if on_date else ""
        with self.connect() as db:
            user = self._acting_user(db, actor)
            if patient_id is not None:
                self._require_view(db, actor, patient_id)
            admin = 1 if user["role"] == "admin" else 0
            rows = db.execute(
                "SELECT a.* FROM appointments a WHERE "
                "(?=1 OR EXISTS(SELECT 1 FROM patient_viewable v WHERE v.patient_id=a.patient_id AND v.user_id=?)) "
                "AND (? IS NULL OR a.patient_id=?) AND (?='' OR substr(a.starts_at,1,10)=?) "
                "ORDER BY a.starts_at LIMIT ?",
                (admin, user["user_id"], patient_id, patient_id, day, day, limit)).fetchall()
            self.audit(db, actor, "read_appointments", "patient", patient_id, {"results": len(rows)})
            return [dict(r) for r in rows]

    # -- images ------------------------------------------------------------------
    def add_image(self, patient_id: int, image_url: Any, caption: Any, actor: str) -> dict[str, Any]:
        url = parse_text(image_url, "image_url", 2000, required=True)
        parsed = urlparse(url)
        if parsed.scheme != "https" or not parsed.netloc:
            raise BadRequest("image_url must be an absolute https:// URL")
        with self.connect() as db:
            self._require_view(db, actor, patient_id)
            cur = db.execute("INSERT INTO patient_images(patient_id,image_url,caption,created_at) VALUES(?,?,?,?)",
                             (patient_id, url, parse_text(caption, "caption", 200), utc_now()))
            self.audit(db, actor, "add_image_reference", "patient", patient_id, {"image_id": cur.lastrowid})
            return dict(db.execute("SELECT * FROM patient_images WHERE image_id=?", (cur.lastrowid,)).fetchone())

    def list_images(self, patient_id: int, actor: str) -> list[dict[str, Any]]:
        with self.connect() as db:
            self._require_view(db, actor, patient_id)
            rows = [dict(r) for r in db.execute(
                "SELECT * FROM patient_images WHERE patient_id=? ORDER BY image_id", (patient_id,))]
            self.audit(db, actor, "read_images", "patient", patient_id)
            return rows
