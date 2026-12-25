def test_health_public_and_auth_required(api):
    assert api.call("GET", "/health")[0] == 200
    assert api.call("GET", "/patients")[0] == 401
    assert api.call("GET", "/patients", token="not-a-token")[0] == 401


def test_security_headers(api):
    _, _, headers = api.call("GET", "/health")
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["Cache-Control"] == "no-store"


def test_actor_comes_from_token_not_header(api, store):
    status, patient, _ = api.call("POST", "/patients", {"mrn": "H-1", "first_name": "Casey", "last_name": "Mockley"},
                                  token=api.tokens["admin1"], headers={"X-Actor": "spoofed"})
    assert status == 201
    events = store.audit_events("patient", patient["patient_id"])
    assert {e["actor"] for e in events} == {"admin1"}


def test_role_enforcement(api):
    t = api.tokens
    assert api.call("POST", "/users", {"username": "x1"}, token=t["prov1"])[0] == 403
    assert api.call("POST", "/patients", {"mrn": "Z", "first_name": "A", "last_name": "B"}, token=t["prov2"])[0] == 403
    # write token but non-admin Clinquiry user
    assert api.call("POST", "/patients", {"mrn": "Z", "first_name": "A", "last_name": "B"}, token=t["prov1"])[0] == 403


def test_idor_blocked_over_http(api, patients):
    p1, p2 = patients
    t = api.tokens["prov1"]
    assert api.call("GET", f"/patients/{p1['patient_id']}", token=t)[0] == 200
    assert api.call("GET", f"/patients/{p2['patient_id']}", token=t)[0] == 404
    assert api.call("GET", "/patients/999999", token=t)[0] == 404


def test_viewable_false_string_revokes(api, store, patients):
    """Regression for A-3: bool('false') used to grant access."""
    _, p2 = patients
    uid = store.user_by_username("prov2")["user_id"]
    path = f"/users/{uid}/patients/{p2['patient_id']}/viewable"
    assert api.call("POST", path, {"viewable": "false"}, token=api.tokens["admin1"])[0] == 200
    assert store.search_patients("prov2") == []
    assert api.call("POST", path, {"viewable": "maybe"}, token=api.tokens["admin1"])[0] == 400


def test_bad_input_is_400_not_404(api):
    t = api.tokens["admin1"]
    assert api.call("GET", "/patients?limit=abc", token=t)[0] == 400
    assert api.call("GET", "/patients?limit=0", token=t)[0] == 400
    assert api.call("POST", "/patients", raw=b"{not json", token=t)[0] == 400
    assert api.call("POST", "/patients", raw=b"[1,2]", token=t)[0] == 400
    assert api.call("GET", "/nope", token=t)[0] == 404
    assert api.call("DELETE", "/patients", token=t)[0] == 405


def test_body_size_cap(api):
    big = b'{"mrn":"' + b"x" * (1_048_576 + 10) + b'"}'
    status = api.call("POST", "/patients", raw=big, token=api.tokens["admin1"])[0]
    assert status in (413, 400) or status is None


def test_conflict_is_409(api):
    t = api.tokens["admin1"]
    body = {"mrn": "DUP", "first_name": "A", "last_name": "B"}
    assert api.call("POST", "/patients", body, token=t)[0] == 201
    status, payload, _ = api.call("POST", "/patients", body, token=t)
    assert status == 409 and "UNIQUE" not in payload["error"]


def test_records_roundtrip(api, patients):
    p1, _ = patients
    t = api.tokens["prov1"]
    body = {"record_type": "lab", "occurred_at": "2026-02-01T09:20:00Z", "title": "Synthetic panel",
            "payload": {"result": "synthetic"}}
    assert api.call("POST", f"/patients/{p1['patient_id']}/records", body, token=t)[0] == 201
    status, rows, _ = api.call("GET", f"/patients/{p1['patient_id']}/records?type=lab", token=t)
    assert status == 200 and rows[0]["payload"] == {"result": "synthetic"}
    assert api.call("GET", "/search/records?q=panel", token=t)[1][0]["title"] == "Synthetic panel"


def test_audit_endpoint_admin_only(api):
    assert api.call("GET", "/audit", token=api.tokens["prov1"])[0] == 403
    assert api.call("GET", "/audit", token=api.tokens["admin1"])[0] == 200
