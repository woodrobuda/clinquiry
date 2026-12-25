# Copyright 2026 Roy Woods
"""Clinquiry adapter for the read-only AI layer.

Patient-level tools enforce Clinquiry's own visibility rules: the AI principal must map to an active Clinquiry
user (an app API token for that user, or a REPO_AI_TOKENS principal named after the Clinquiry username).
Admins see all patients; providers see only patients on their viewable list, and unknown or
non-viewable patients are indistinguishable (no existence oracle). Outputs are masked: initials,
birth year, MRN suffix; record payload values, addresses, phones, images and credentials are never
returned. Writes (patients, records, safety flags, appointments, lists) stay in the Clinquiry API/portal.
"""

from __future__ import annotations

import json
import os
from collections.abc import Mapping
from typing import Any

from ..service import APPOINTMENT_STATUSES, RECORD_TYPES
from .killswitch import require_enabled
from .redaction import mask_name, year_only
from .runtime import AdapterSpec, Runtime, build_runtime
from .sqlite_source import ReadOnlySQLite, app_token_resolver
from .tools import Principal, Tool, ToolError

ID_SCHEMA = {"type": "integer", "minimum": 1, "maximum": 2_147_483_647}
LIMIT = {"type": "integer", "minimum": 1, "maximum": 100, "default": 25}
SYSTEM_PROMPT = """\
Application: Clinquiry, a physician information exchange (patient directory, clinical record categories, \
appointments, safety flags) with a provider portal. Patient-level tools only show patients the signed-in Clinquiry \
user may view. You see masked identifiers and record metadata (type, date, title), never full record payloads. \
Do not give diagnosis, dosing or treatment advice. You cannot add records, change safety flags, book appointments \
or change patient lists; use propose_change for a clinician or administrator to review.
"""
HOW_TO_APPLY = (
    "A Clinquiry user with the required API role makes the change through the Clinquiry API or provider portal "
    "(e.g. POST /patients/{id}/records or /patients/{id}/safety with a 'write' token; viewable lists need an "
    "admin). Nothing was changed by the AI."
)
NOT_VISIBLE = "unknown patient id or not visible to this user"


def _mrn_hint(mrn: Any) -> str:
    text = str(mrn or "")
    return f"…{text[-2:]}" if len(text) > 2 else "…"


def _masked_patient(row: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "patient_id": row["patient_id"],
        "initials": f"{mask_name(row.get('first_name'))}{mask_name(row.get('last_name'))}",
        "mrn_hint": _mrn_hint(row.get("mrn")),
        "birth_year": year_only(row.get("birth_date")),
        "sex": row.get("sex") or "",
        "language": row.get("language") or "",
        "state": row.get("state") or "",
    }


class ClinquiryTools:
    def __init__(self, source: ReadOnlySQLite) -> None:
        self.db = source

    def _user(self, principal: Principal) -> dict[str, Any]:
        username = principal.id.removeprefix("app:")
        users = self.db.rows("SELECT user_id, username, role FROM app_users WHERE username=? AND active=1", (username,))
        if not users:
            raise ToolError("patient-level tools need an active Clinquiry user (use that user's API token)")
        return users[0]

    def _visible_filter(self, principal: Principal) -> tuple[str, tuple[Any, ...]]:
        user = self._user(principal)
        if user["role"] == "admin":
            return "1=1", ()
        return (
            "EXISTS(SELECT 1 FROM patient_viewable v WHERE v.patient_id=p.patient_id AND v.user_id=?)",
            (user["user_id"],),
        )

    def _patient(self, patient_id: int, principal: Principal) -> dict[str, Any]:
        where, params = self._visible_filter(principal)
        return self.db.one(
            f"SELECT p.* FROM patients p WHERE p.patient_id=? AND {where}",  # noqa: S608
            (patient_id, *params),
            missing=NOT_VISIBLE,
        )

    def directory_summary(self, _args: dict[str, Any]) -> dict[str, Any]:
        return {
            "patients": self.db.scalar("SELECT COUNT(*) FROM patients"),
            "users_by_role": {
                r["role"]: r["n"]
                for r in self.db.rows("SELECT role, COUNT(*) AS n FROM app_users WHERE active=1 GROUP BY role")
            },
            "records_by_type": {
                r["record_type"]: r["n"]
                for r in self.db.rows(
                    "SELECT record_type, COUNT(*) AS n FROM patient_records GROUP BY record_type ORDER BY record_type"
                )
            },
            "appointments_by_status": {
                r["status"]: r["n"]
                for r in self.db.rows("SELECT status, COUNT(*) AS n FROM appointments GROUP BY status")
            },
        }

    def reference_data(self, _args: dict[str, Any]) -> dict[str, Any]:
        return {
            "record_types": sorted(RECORD_TYPES),
            "appointment_statuses": sorted(APPOINTMENT_STATUSES),
            "user_roles": {"provider": "sees patients on their viewable list", "admin": "sees all patients"},
            "api_roles": {
                "read": "GET endpoints",
                "write": "records, safety flags, appointments",
                "admin": "users, viewable lists, audit",
            },
        }

    def appointment_stats(self, args: dict[str, Any]) -> dict[str, Any]:
        rows = self.db.rows(
            "SELECT substr(starts_at,1,10) AS day, status, department, COUNT(*) AS n FROM appointments "
            "WHERE (?='' OR substr(starts_at,1,10)>=?) AND (?='' OR substr(starts_at,1,10)<=?) "
            "GROUP BY day, status, department ORDER BY day LIMIT 500",
            (args["from_date"], args["from_date"], args["to_date"], args["to_date"]),
        )
        return {"rows": rows}

    def search_patients(self, args: dict[str, Any], principal: Principal) -> list[dict[str, Any]]:
        if not (args["mrn"] or args["last_name_prefix"]):
            raise ToolError("give mrn or last_name_prefix")
        where, params = self._visible_filter(principal)
        rows = self.db.rows(
            f"SELECT p.* FROM patients p WHERE {where} AND (?='' OR p.mrn=?) "  # noqa: S608
            "AND (?='' OR p.last_name LIKE ? ESCAPE '\\') ORDER BY p.last_name, p.first_name LIMIT ?",
            (
                *params,
                args["mrn"],
                args["mrn"],
                args["last_name_prefix"],
                args["last_name_prefix"].replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%",
                args["limit"],
            ),
        )
        return [_masked_patient(r) for r in rows]

    def patient_overview(self, args: dict[str, Any], principal: Principal) -> dict[str, Any]:
        patient = self._patient(args["patient_id"], principal)
        pid = patient["patient_id"]
        records = self.db.rows(
            "SELECT record_type, COUNT(*) AS n, MAX(occurred_at) AS latest FROM patient_records WHERE patient_id=? "
            "GROUP BY record_type ORDER BY record_type",
            (pid,),
        )
        appts = self.db.rows(
            "SELECT status, COUNT(*) AS n, MAX(starts_at) AS latest FROM appointments WHERE patient_id=? "
            "GROUP BY status",
            (pid,),
        )
        return {
            **_masked_patient(patient),
            "caution_flags_set": bin(int(patient.get("caution_bits") or 0)).count("1"),
            "adverse_reactions_recorded": bool(patient.get("adverse_reactions")),
            "records": records,
            "appointments": appts,
            "images": self.db.scalar("SELECT COUNT(*) FROM patient_images WHERE patient_id=?", (pid,)),
        }

    def list_record_index(self, args: dict[str, Any], principal: Principal) -> list[dict[str, Any]]:
        patient = self._patient(args["patient_id"], principal)
        rows = self.db.rows(
            "SELECT record_id, record_type, occurred_at, title, payload FROM patient_records WHERE patient_id=? "
            "AND (?='' OR record_type=?) ORDER BY occurred_at DESC, record_id DESC LIMIT ?",
            (patient["patient_id"], args["record_type"], args["record_type"], args["limit"]),
        )
        out = []
        for row in rows:
            try:
                keys = sorted(json.loads(row["payload"]))[:20]
            except (ValueError, TypeError):
                keys = []
            out.append(
                {
                    "record_id": row["record_id"],
                    "record_type": row["record_type"],
                    "occurred_at": row["occurred_at"],
                    "title": row["title"],
                    "payload_fields": keys,
                }
            )
        return out

    def tools(self) -> list[Tool]:
        obj = "object"
        record_type = {"type": "string", "enum": ["", *sorted(RECORD_TYPES)], "default": ""}
        date = {"type": "string", "maxLength": 10, "default": ""}
        pid = {
            "type": obj,
            "properties": {"patient_id": ID_SCHEMA},
            "required": ["patient_id"],
            "additionalProperties": False,
        }
        return [
            Tool(
                "directory_summary",
                "Counts of patients, users by role, records by type and appointments by status (no identifiers).",
                self.directory_summary,
            ),
            Tool("reference_data", "Record types, appointment statuses and role meanings.", self.reference_data),
            Tool(
                "appointment_stats",
                "Appointment counts per day, status and department (aggregate).",
                self.appointment_stats,
                {"type": obj, "properties": {"from_date": date, "to_date": date}, "additionalProperties": False},
            ),
            Tool(
                "search_patients",
                "Find visible patients by exact MRN or last-name prefix; masked results.",
                self.search_patients,
                {
                    "type": obj,
                    "properties": {
                        "mrn": {"type": "string", "maxLength": 64, "default": ""},
                        "last_name_prefix": {"type": "string", "maxLength": 40, "default": ""},
                        "limit": LIMIT,
                    },
                    "additionalProperties": False,
                },
                min_role="analyst",
                principal_aware=True,
            ),
            Tool(
                "patient_overview",
                "Masked overview of one visible patient: record counts by type, appointment "
                "counts, whether safety flags are set.",
                self.patient_overview,
                pid,
                min_role="analyst",
                principal_aware=True,
            ),
            Tool(
                "list_record_index",
                "Index of a visible patient's records (type, date, title, payload field names; values not shown).",
                self.list_record_index,
                {
                    "type": obj,
                    "properties": {"patient_id": ID_SCHEMA, "record_type": record_type, "limit": LIMIT},
                    "required": ["patient_id"],
                    "additionalProperties": False,
                },
                min_role="analyst",
                principal_aware=True,
            ),
        ]


def build(env: Mapping[str, str] | None = None) -> Runtime:
    source_env = dict(os.environ if env is None else env)
    require_enabled(source_env)  # kill switch: nothing (database, auth, model) is touched while AI is off
    source = ReadOnlySQLite(source_env.get("CLINQUIRY_DATABASE", "clinquiry.sqlite3"))
    spec = AdapterSpec(
        app_name="clinquiry",
        tools=ClinquiryTools(source).tools(),
        system_prompt=SYSTEM_PROMPT,
        how_to_apply=HOW_TO_APPLY,
        extra_sensitive_keys=(
            "mrn",
            "phone",
            "address",
            "postal_code",
            "password_hash",
            "image_url",
            "payload",
            "adverse_reactions",
            "session_id",
        ),
        principal_resolver=app_token_resolver(source),
    )
    return build_runtime(spec, source_env)
