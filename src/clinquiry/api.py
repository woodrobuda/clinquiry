"""JSON API routes. Authentication, limits and error mapping live in core.JSONHandler."""
from __future__ import annotations

from typing import Any

from .core import JSONHandler, Principal, parse_bool, parse_int, parse_text, route
from .demo import seed_demo
from .service import Clinquiry

Q = dict[str, str]
B = dict[str, Any]


def _pid(params: Q, key: str = "patient_id") -> int:
    return parse_int(params[key], key, 1)


def search_patients(s: Clinquiry, p: Principal, params: Q, q: Q, b: B):
    return 200, s.search_patients(p.actor, q.get("mrn", ""), q.get("first_name", ""), q.get("last_name", ""),
                                  q.get("limit", "50"))


def get_patient(s: Clinquiry, p: Principal, params: Q, q: Q, b: B):
    return 200, s.patient_profile(_pid(params), p.actor)


def create_patient(s: Clinquiry, p: Principal, params: Q, q: Q, b: B):
    return 201, s.create_patient(b, p.actor)


def update_safety(s: Clinquiry, p: Principal, params: Q, q: Q, b: B):
    return 200, s.update_safety(_pid(params), p.actor, b.get("caution_bits"), b.get("adverse_reactions"))


def list_records(s: Clinquiry, p: Principal, params: Q, q: Q, b: B):
    return 200, s.list_records(_pid(params), p.actor, q.get("type") or None, q.get("limit", "500"))


def add_record(s: Clinquiry, p: Principal, params: Q, q: Q, b: B):
    return 201, s.add_record(_pid(params), b, p.actor)


def search_records(s: Clinquiry, p: Principal, params: Q, q: Q, b: B):
    return 200, s.search_records(q.get("q", ""), p.actor, q.get("type") or None, q.get("limit", "100"))


def list_appointments(s: Clinquiry, p: Principal, params: Q, q: Q, b: B):
    patient = parse_int(q["patient_id"], "patient_id", 1) if q.get("patient_id") else None
    return 200, s.list_appointments(p.actor, patient, q.get("date") or None, q.get("limit", "500"))


def add_appointment(s: Clinquiry, p: Principal, params: Q, q: Q, b: B):
    return 201, s.add_appointment(b, p.actor)


def create_user(s: Clinquiry, p: Principal, params: Q, q: Q, b: B):
    return 201, s.create_user(b.get("username", ""), b.get("display_name", ""), b.get("role", "provider"),
                              actor=p.actor)


def user_patients(s: Clinquiry, p: Principal, params: Q, q: Q, b: B):
    return 200, s.list_user_patients(_pid(params, "user_id"), parse_bool(q.get("viewable", "false"), "viewable"),
                                     p.actor)


def update_list(s: Clinquiry, p: Principal, params: Q, q: Q, b: B):
    action = parse_text(b.get("action", "add"), "action", 10)
    if action not in {"add", "remove"}:
        return 400, {"error": "action must be add or remove"}
    return 200, s.update_patient_list(_pid(params, "user_id"), parse_int(b["patient_id"], "patient_id", 1),
                                      action == "add", p.actor)


def set_viewable(s: Clinquiry, p: Principal, params: Q, q: Q, b: B):
    return 200, s.set_viewable(_pid(params, "user_id"), _pid(params),
                               parse_bool(b.get("viewable", True), "viewable"), p.actor)


def list_images(s: Clinquiry, p: Principal, params: Q, q: Q, b: B):
    return 200, s.list_images(_pid(params), p.actor)


def add_image(s: Clinquiry, p: Principal, params: Q, q: Q, b: B):
    return 201, s.add_image(_pid(params), b.get("image_url"), b.get("caption", ""), p.actor)


def demo_seed(s: Clinquiry, p: Principal, params: Q, q: Q, b: B):
    return 200, seed_demo(s, p.actor)


def audit(s: Clinquiry, p: Principal, params: Q, q: Q, b: B):
    with s.connect() as db:
        s._require_admin(db, p.actor)
    return 200, s.audit_events(q.get("entity_type") or None, q.get("entity_id") or None, q.get("limit", "100"))


ID = r"(?P<patient_id>[0-9]{1,12})"
UID = r"(?P<user_id>[0-9]{1,12})"


class Handler(JSONHandler):
    routes = (
        route("GET", r"/patients", "read", search_patients),
        route("POST", r"/patients", "write", create_patient),
        route("GET", rf"/patients/{ID}", "read", get_patient),
        route("POST", rf"/patients/{ID}/safety", "write", update_safety),
        route("GET", rf"/patients/{ID}/records", "read", list_records),
        route("POST", rf"/patients/{ID}/records", "write", add_record),
        route("GET", rf"/patients/{ID}/images", "read", list_images),
        route("POST", rf"/patients/{ID}/images", "write", add_image),
        route("GET", r"/search/records", "read", search_records),
        route("GET", r"/appointments", "read", list_appointments),
        route("POST", r"/appointments", "write", add_appointment),
        route("POST", r"/users", "admin", create_user),
        route("GET", rf"/users/{UID}/patients", "read", user_patients),
        route("POST", rf"/users/{UID}/patients", "write", update_list),
        route("POST", rf"/users/{UID}/patients/{ID}/viewable", "admin", set_viewable),
        route("POST", r"/demo/seed", "admin", demo_seed),
        route("GET", r"/audit", "admin", audit),
    )
