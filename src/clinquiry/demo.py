"""Fresh synthetic demo data. Every value is generated here; nothing is copied from legacy files.

Names come from small invented word lists, MRNs use the DEMO- prefix, phone numbers use the
fictional 555-01xx range, addresses are on "Example" streets in the fictional state "ZZ".
"""
from __future__ import annotations

import random
from datetime import date, datetime, timedelta, timezone
from typing import Any

FIRST = ["Avery", "Blake", "Casey", "Devon", "Emery", "Finley", "Harper", "Jordan", "Kendall",
         "Logan", "Morgan", "Quinn", "Riley", "Rowan", "Sawyer", "Taylor"]
LAST = ["Example", "Sample", "Testcase", "Placeholder", "Fictional", "Demoson", "Mockley", "Synthwood"]
TYPES = ["note", "problem", "lab", "micro_lab", "procedure", "imaging", "extramural", "correspondence",
         "vital", "allergy"]


def synthetic_patients(count: int = 12, seed: int = 20261113) -> list[dict[str, Any]]:
    rng = random.Random(seed)  # noqa: S311 - not security sensitive; deterministic demo data
    people = []
    for i in range(1, count + 1):
        born = date(1940, 1, 1) + timedelta(days=rng.randrange(0, 365 * 70))
        people.append({
            "mrn": f"DEMO-{i:04d}", "first_name": rng.choice(FIRST), "last_name": rng.choice(LAST),
            "birth_date": born.isoformat(), "sex": rng.choice(["F", "M", "X"]), "language": "English",
            "address": f"{rng.randrange(100, 999)} Example Street", "city": "Testville", "state": "ZZ",
            "postal_code": "00000", "phone": f"555-01{rng.randrange(0, 100):02d}",
        })
    return people


def synthetic_records(rng: random.Random, count: int = 4) -> list[dict[str, Any]]:
    base = datetime(2026, 1, 5, 9, 0, tzinfo=timezone.utc)
    out = []
    for _ in range(count):
        kind = rng.choice(TYPES)
        out.append({"record_type": kind,
                    "occurred_at": (base + timedelta(days=rng.randrange(0, 300))).isoformat(),
                    "title": f"Synthetic {kind.replace('_', ' ')} entry",
                    "payload": {"text": "Fabricated demonstration content.", "status": "final"}})
    return out


def seed_demo(service: Any, admin_actor: str, provider_username: str = "demo-provider",
              count: int = 12) -> dict[str, Any]:
    """Create synthetic patients, records, appointments, and a provider who may view half of them."""
    if service.search_patients(admin_actor, mrn="DEMO-0001", limit=1):
        return {"status": "already seeded"}
    provider = service.user_by_username(provider_username) or service.create_user(
        provider_username, "Demo Provider", "provider", actor=admin_actor)
    rng = random.Random(7)  # noqa: S311 - deterministic demo data
    created = []
    for index, person in enumerate(synthetic_patients(count)):
        patient = service.create_patient(person, admin_actor)
        pid = patient["patient_id"]
        created.append(pid)
        for record in synthetic_records(rng):
            service.add_record(pid, record, admin_actor)
        service.add_appointment({"patient_id": pid, "provider_user_id": provider["user_id"],
                                 "starts_at": f"2026-12-{(index % 20) + 1:02d}T{9 + index % 8:02d}:00:00+00:00",
                                 "appointment_type": "follow-up", "provider": "Demo Provider",
                                 "summary": "Synthetic appointment"}, admin_actor)
        if index % 2 == 0:
            service.set_viewable(provider["user_id"], pid, True, admin_actor)
    return {"status": "seeded", "patients": len(created), "provider_user_id": provider["user_id"]}
