import re
import secrets

import pytest

from clinquiry.portal import create_app
from clinquiry.portal import procedures as proc


@pytest.fixture()
def portal(store, patients, password):
    store.set_password("prov1", password)
    app = create_app(store.database, secrets.token_urlsafe(48), cookie_secure=False)
    app.testing = True
    return app.test_client()


def _csrf(client, path="/login"):
    html = client.get(path).get_data(as_text=True)
    return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)


def _login(client, password, user="prov1"):
    return client.post("/login", data={"username": user, "password": password, "csrf_token": _csrf(client)})


def test_requires_login(portal):
    response = portal.get("/")
    assert response.status_code == 302 and "/login" in response.headers["Location"]


def test_login_requires_csrf(portal, password):
    assert portal.post("/login", data={"username": "prov1", "password": password}).status_code == 400


def test_login_and_main_page(portal, password, patients):
    assert _login(portal, password).status_code == 302
    page = portal.get("/").get_data(as_text=True)
    assert "Example, Avery" in page and "Sample, Blake" not in page


def test_wrong_password_and_lockout(portal, store, password):
    for _ in range(proc.MAX_FAILED_LOGINS):
        assert _login(portal, "wrong-password-123").status_code == 401
    # Correct password now refused because the account is locked.
    assert _login(portal, password).status_code == 401


def test_password_not_truncated(portal, store, password):
    assert _login(portal, password[:16] if len(password) > 16 else password + "x").status_code == 401


def test_idor_blocked_in_portal(portal, password, patients):
    p1, p2 = patients
    _login(portal, password)
    assert portal.get(f"/patient/{p1['patient_id']}/demographics").status_code == 200
    assert portal.get(f"/patient/{p2['patient_id']}/demographics").status_code == 404
    assert portal.get(f"/patient/{p2['patient_id']}/laboratory").status_code == 404
    assert portal.get(f"/patient/{p1['patient_id']}/nonsense").status_code == 404


def test_output_is_escaped(store, password):
    evil = store.create_patient({"mrn": "XSS-1", "first_name": "<script>alert(1)</script>", "last_name": "Zed"},
                                "admin1")
    store.set_viewable(store.user_by_username("prov1")["user_id"], evil["patient_id"], True, "admin1")
    store.set_password("prov1", password)
    app = create_app(store.database, secrets.token_urlsafe(48), cookie_secure=False)
    client = app.test_client()
    _login(client, password)
    html = client.get(f"/patient/{evil['patient_id']}/demographics").get_data(as_text=True)
    assert "<script>alert(1)</script>" not in html and "&lt;script&gt;" in html


def test_tabs_render_records(portal, store, password, patients):
    p1, _ = patients
    store.add_record(p1["patient_id"], {"record_type": "lab", "title": "Synthetic CBC", "payload": {"x": "1"}},
                     "admin1")
    _login(portal, password)
    assert "Synthetic CBC" in portal.get(f"/patient/{p1['patient_id']}/laboratory").get_data(as_text=True)
    events = store.audit_events("patient", p1["patient_id"])
    assert any(e["actor"] == "prov1" and e["action"] == "portal_view_laboratory" for e in events)


def test_logout_is_server_side(portal, store, password):
    _login(portal, password)
    token = _csrf(portal, "/")
    with portal.session_transaction() as sess:
        sid = sess["sid"]
    assert portal.post("/logout", data={"csrf_token": token}).status_code == 302
    assert proc.resolve_session(store, sid) is None


def test_logout_requires_csrf(portal, password):
    _login(portal, password)
    assert portal.post("/logout", data={}).status_code == 400


def test_security_headers_and_cookie_flags(store, password, patients):
    store.set_password("prov1", password)
    app = create_app(store.database, secrets.token_urlsafe(48), cookie_secure=True)
    client = app.test_client()
    response = client.get("/login")
    assert "frame-ancestors 'none'" in response.headers["Content-Security-Policy"]
    cookie = response.headers.get("Set-Cookie", "")
    assert "HttpOnly" in cookie and "Secure" in cookie and "SameSite=Strict" in cookie


def test_short_secret_rejected(store):
    with pytest.raises(ValueError):
        create_app(store.database, "short")


def test_appointments_and_requested_lists(portal, store, password, patients):
    p1, _ = patients
    uid = store.user_by_username("prov1")["user_id"]
    store.add_appointment({"patient_id": p1["patient_id"], "provider_user_id": uid,
                           "starts_at": "2026-12-03T09:00:00+00:00", "summary": "Synthetic visit"}, "admin1")
    store.update_patient_list(uid, p1["patient_id"], True, "prov1")
    _login(portal, password)
    assert "Synthetic visit" in portal.get("/appointments?date=2026-12-03").get_data(as_text=True)
    assert "Example, Avery" in portal.get("/patients/requested?last_name=Ex").get_data(as_text=True)
    assert "Example, Avery" not in portal.get("/patients/requested?last_name=Zz").get_data(as_text=True)
    assert "Example, Avery" in portal.get("/query?last_name=Exa").get_data(as_text=True)
    for path in ("/me", "/help", "/welcome", "/patients/available"):
        assert portal.get(path).status_code == 200
