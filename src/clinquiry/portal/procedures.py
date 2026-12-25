"""Python equivalents of the eight Sybase stored procedures the 1999 Clinquiry Portal rx20 portal called.

The original procedures were not in the archive; these are rebuilt on Clinquiry's synthetic schema
from the column lists the generated servlets bound. Every function takes the authenticated
user and enforces per-patient visibility (fixes C-2 IDOR). SSNs are never stored or returned
(fixes C-8 full-SSN display). All SQL is parameterised.
"""
from __future__ import annotations

import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

from ..passwords import DUMMY_HASH, verify_password
from ..service import Clinquiry

MAX_FAILED_LOGINS = 5
LOCKOUT = timedelta(minutes=15)
IDLE_TIMEOUT = timedelta(minutes=30)
ABSOLUTE_TIMEOUT = timedelta(hours=8)

# PatientInfo_S rendered seven tabs; six map to record categories, one to demographics.
TABS: dict[str, tuple[str, ...]] = {
    "provider_care": ("note", "problem", "history", "vital", "allergy", "immunization", "diet", "device",
                      "service_history"),
    "laboratory": ("lab", "micro_lab"),
    "procedures": ("procedure",),
    "imaging": ("imaging",),
    "extramural": ("extramural",),
    "correspondence": ("correspondence",),
}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def ver_log(store: Clinquiry, username: str, password: str) -> dict[str, Any] | None:
    """dbo.ver_log: verify a login. Hashed (scrypt) comparison, no truncation, lockout."""
    user = store.user_by_username(username)
    if user is None or not user["active"] or not user["password_hash"]:
        verify_password(password, DUMMY_HASH)  # equalise timing
        with store.connect() as db:
            store.audit(db, username[:64] or "-", "portal_login_failed", "user", None)
        return None
    if user["locked_until"] and datetime.fromisoformat(user["locked_until"]) > _now():
        with store.connect() as db:
            store.audit(db, user["username"], "portal_login_locked", "user", user["user_id"])
        return None
    ok = verify_password(password, user["password_hash"])
    with store.connect() as db:
        if ok:
            db.execute("UPDATE app_users SET failed_logins=0, locked_until=NULL WHERE user_id=?", (user["user_id"],))
            store.audit(db, user["username"], "portal_login", "user", user["user_id"])
            return {"user_id": user["user_id"], "username": user["username"], "role": user["role"]}
        failures = user["failed_logins"] + 1
        locked = (_now() + LOCKOUT).isoformat() if failures >= MAX_FAILED_LOGINS else None
        db.execute("UPDATE app_users SET failed_logins=?, locked_until=? WHERE user_id=?",
                   (0 if locked else failures, locked, user["user_id"]))
        store.audit(db, user["username"], "portal_login_failed", "user", user["user_id"])
    return None


def open_session(store: Clinquiry, user_id: int) -> str:
    sid = secrets.token_urlsafe(32)
    now = _now().isoformat()
    with store.connect() as db:
        db.execute("INSERT INTO portal_sessions VALUES(?,?,?,?)", (sid, user_id, now, now))
    return sid


def resolve_session(store: Clinquiry, sid: str | None) -> dict[str, Any] | None:
    """Server-side session check (fixes C-7 client-side-only logout)."""
    if not sid:
        return None
    with store.connect() as db:
        row = db.execute(
            "SELECT s.*, u.username, u.role, u.display_name, u.active FROM portal_sessions s "
            "JOIN app_users u ON u.user_id=s.user_id WHERE s.session_id=?", (sid,)).fetchone()
        if row is None:
            return None
        now = _now()
        if (not row["active"] or now - datetime.fromisoformat(row["last_seen_at"]) > IDLE_TIMEOUT
                or now - datetime.fromisoformat(row["created_at"]) > ABSOLUTE_TIMEOUT):
            db.execute("DELETE FROM portal_sessions WHERE session_id=?", (sid,))
            return None
        db.execute("UPDATE portal_sessions SET last_seen_at=? WHERE session_id=?", (now.isoformat(), sid))
        return dict(row)


def close_session(store: Clinquiry, sid: str | None, username: str) -> None:
    with store.connect() as db:
        db.execute("DELETE FROM portal_sessions WHERE session_id=?", (sid or "",))
        store.audit(db, username, "portal_logout", "user", None)


def get_user_name(store: Clinquiry, username: str) -> dict[str, Any]:
    """dbo.get_user_name: provider identity for the frame header / doc_id page."""
    user = store.user_by_username(username)
    if user is None:
        return {}
    return {"user_id": user["user_id"], "username": user["username"], "display_name": user["display_name"],
            "role": user["role"]}


def avaiblelist(store: Clinquiry, username: str, limit: int = 200) -> list[dict[str, Any]]:
    """dbo.avaiblelist: patients this provider may open."""
    return store.search_patients(username, limit=limit)


def get_patient_name(store: Clinquiry, username: str, patient_id: int) -> dict[str, Any]:
    """dbo.get_patient_name: name banner for a selected patient (access-checked)."""
    patient = store.patient_profile(patient_id, username)
    return {"patient_id": patient["patient_id"], "first_name": patient["first_name"],
            "last_name": patient["last_name"], "mrn": patient["mrn"]}


def appointmentlist(store: Clinquiry, username: str, day: str | None = None) -> list[dict[str, Any]]:
    """dbo.appointmentlist: the logged-in provider's appointments (optionally for one day)."""
    user = store.user_by_username(username)
    rows = store.list_appointments(username, None, day, 500)
    names = {p["patient_id"]: p for p in store.search_patients(username, limit=200)}
    mine = [r for r in rows if user and r["provider_user_id"] == user["user_id"]]
    for row in mine:
        patient = names.get(row["patient_id"], {})
        row["first_name"], row["last_name"] = patient.get("first_name", ""), patient.get("last_name", "")
    return mine


def filteredlist(store: Clinquiry, username: str, last_name: str = "") -> list[dict[str, Any]]:
    """dbo.filteredlist: patients on this provider's own list, filtered by last name."""
    user = store.user_by_username(username)
    if user is None:
        return []
    rows = store.list_user_patients(user["user_id"], False, username)
    needle = last_name.strip().lower()
    return [r for r in rows if not needle or r["last_name"].lower().startswith(needle)]


def getdemographics(store: Clinquiry, username: str, patient_id: int) -> dict[str, Any]:
    """dbo.getdemographics: demographic tab. No SSN column exists in the new schema."""
    return store.patient_profile(patient_id, username)


def get_patient_info(store: Clinquiry, username: str, patient_id: int, tab: str) -> dict[str, Any]:
    """dbo.get_patient_info: patient banner plus the records for one encounter tab."""
    if tab not in TABS:
        raise KeyError(tab)
    patient = get_patient_name(store, username, patient_id)
    records = store.records_of_types(patient_id, username, list(TABS[tab]), 500, action=f"portal_view_{tab}")
    return {"patient": patient, "records": records}
