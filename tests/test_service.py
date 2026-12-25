import pytest

from clinquiry.core import BadRequest, Forbidden, NotFound


def test_admin_only_patient_creation(store):
    with pytest.raises(Forbidden):
        store.create_patient({"mrn": "X", "first_name": "A", "last_name": "B"}, "prov1")


def test_provider_sees_only_viewable(store, patients):
    p1, p2 = patients
    assert [p["mrn"] for p in store.search_patients("prov1")] == ["T-1"]
    assert store.patient_profile(p1["patient_id"], "prov1")["mrn"] == "T-1"
    with pytest.raises(NotFound):
        store.patient_profile(p2["patient_id"], "prov1")
    with pytest.raises(NotFound):
        store.list_records(p2["patient_id"], "prov1")
    assert store.search_patients("prov2") == []
    assert len(store.search_patients("admin1")) == 2


def test_unknown_actor_rejected(store):
    with pytest.raises(Forbidden):
        store.search_patients("nobody")


def test_reads_are_audited_with_actor(store, patients):
    p1, _ = patients
    store.patient_profile(p1["patient_id"], "prov1")
    store.list_records(p1["patient_id"], "prov1")
    events = store.audit_events("patient", p1["patient_id"])
    actions = {(e["actor"], e["action"]) for e in events}
    assert ("prov1", "read_patient") in actions and ("prov1", "read_records") in actions


def test_records_and_search_scoped(store, patients):
    p1, p2 = patients
    store.add_record(p1["patient_id"], {"record_type": "lab", "title": "Panel alpha", "payload": {"v": 1}}, "admin1")
    store.add_record(p2["patient_id"], {"record_type": "lab", "title": "Panel alpha", "payload": {"v": 2}}, "admin1")
    assert len(store.search_records("alpha", "admin1")) == 2
    hits = store.search_records("alpha", "prov1")
    assert len(hits) == 1 and hits[0]["patient_id"] == p1["patient_id"]
    with pytest.raises(BadRequest):
        store.add_record(p1["patient_id"], {"record_type": "bogus"}, "admin1")
    with pytest.raises(BadRequest):
        store.add_record(p1["patient_id"], {"record_type": "lab", "payload": [1]}, "admin1")


def test_revoking_view_removes_list_entry(store, patients):
    p1, _ = patients
    uid = store.user_by_username("prov1")["user_id"]
    store.update_patient_list(uid, p1["patient_id"], True, "prov1")
    assert len(store.list_user_patients(uid, False, "prov1")) == 1
    store.set_viewable(uid, p1["patient_id"], False, "admin1")
    assert store.list_user_patients(uid, False, "prov1") == []


def test_cannot_read_other_users_lists(store, patients):
    uid1 = store.user_by_username("prov1")["user_id"]
    with pytest.raises(NotFound):
        store.list_user_patients(uid1, True, "prov2")


def test_image_url_must_be_https(store, patients):
    p1, _ = patients
    for bad in ("javascript:alert(1)", "http://example.test/x.png", "file:///etc/passwd", "data:image/png;base64,AA"):
        with pytest.raises(BadRequest):
            store.add_image(p1["patient_id"], bad, "", "admin1")
    assert store.add_image(p1["patient_id"], "https://images.example.test/x.png", "c", "prov1")["image_id"]


def test_appointments_scoped(store, patients):
    p1, p2 = patients
    store.add_appointment({"patient_id": p1["patient_id"], "starts_at": "2026-12-01T09:00:00Z"}, "admin1")
    store.add_appointment({"patient_id": p2["patient_id"], "starts_at": "2026-12-01T10:00:00Z"}, "admin1")
    assert len(store.list_appointments("prov1", on_date="2026-12-01")) == 1
    assert len(store.list_appointments("admin1", on_date="2026-12-01")) == 2
    with pytest.raises(BadRequest):
        store.add_appointment({"patient_id": p1["patient_id"], "starts_at": "nope"}, "admin1")
    with pytest.raises(BadRequest):
        store.add_appointment({"patient_id": p1["patient_id"], "starts_at": "2026-12-01T09:00:00Z",
                               "status": "weird"}, "admin1")


def test_safety_validation(store, patients):
    p1, _ = patients
    with pytest.raises(BadRequest):
        store.update_safety(p1["patient_id"], "admin1")
    with pytest.raises(BadRequest):
        store.update_safety(p1["patient_id"], "admin1", caution_bits=-1)
    assert store.update_safety(p1["patient_id"], "prov1", caution_bits=3)["caution_bits"] == 3


def test_seed_demo_is_synthetic_and_idempotent(store):
    from clinquiry.demo import seed_demo
    result = seed_demo(store, "admin1")
    assert result["status"] == "seeded"
    assert seed_demo(store, "admin1")["status"] == "already seeded"
    everyone = store.search_patients("admin1", limit=200)
    assert all(p["mrn"].startswith("DEMO-") and p["state"] == "ZZ" for p in everyone)
    assert len(store.search_patients("demo-provider", limit=200)) == len(everyone) // 2
