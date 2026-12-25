# Copyright 2026 Roy Woods
"""Modernized portal look: every page keeps its route and content, is accessible and CSP-compatible."""

import re
import secrets
from pathlib import Path

import pytest

from clinquiry.portal import create_app

STATIC = Path(__file__).resolve().parents[1] / "src" / "clinquiry" / "portal" / "static" / "portal.css"


@pytest.fixture()
def client(store, patients, password):
    store.set_password("prov1", password)
    app = create_app(store.database, secrets.token_urlsafe(48), cookie_secure=False)
    c = app.test_client()
    html = c.get("/login").get_data(as_text=True)
    token = re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)
    c.post("/login", data={"username": "prov1", "password": password, "csrf_token": token})
    return c


def test_stylesheet_is_local_and_supports_dark_mode():
    css = STATIC.read_text(encoding="utf-8")
    assert "http://" not in css and "https://" not in css and "@import" not in css and "url(" not in css
    assert "prefers-color-scheme:dark" in css and ":focus-visible" in css and "prefers-reduced-motion" in css


def test_login_page_labels_and_landmarks(store):
    app = create_app(store.database, secrets.token_urlsafe(48), cookie_secure=False)
    html = app.test_client().get("/login").get_data(as_text=True)
    assert '<label for="username">' in html and 'id="username"' in html
    assert '<label for="password">' in html and 'id="password"' in html
    assert 'href="#main"' in html and '<main id="main">' in html


@pytest.mark.parametrize(
    ("path", "current"),
    [
        ("/", "Home"),
        ("/patients/available", "Available patients"),
        ("/patients/requested", "My list"),
        ("/appointments", "Appointments"),
        ("/query", "Find patient"),
        ("/help", "Help"),
    ],
)
def test_every_page_marks_current_nav_and_has_no_inline_code(client, path, current):
    response = client.get(path)
    html = response.get_data(as_text=True)
    assert response.status_code == 200
    assert re.search(r'aria-current="page"[^>]*>' + re.escape(current) + "<", html)
    assert "<script" not in html and "style=" not in html and " on" + "click" not in html
    assert '<main id="main">' in html and "Log out" in html


def test_patient_tabs_and_tables_are_accessible(client, patients):
    p1, _ = patients
    html = client.get(f"/patient/{p1['patient_id']}/demographics").get_data(as_text=True)
    assert 'aria-label="Record categories"' in html and 'aria-current="page"' in html
    listing = client.get("/patients/available").get_data(as_text=True)
    assert 'class="table-wrap"' in listing and '<th scope="col">MRN</th>' in listing
