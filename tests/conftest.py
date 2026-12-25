"""Shared fixtures. All data is generated in-test; no legacy fixtures are used."""
from __future__ import annotations

import http.client
import importlib.util
import json
import secrets
import threading

import pytest

from clinquiry.api import Handler
from clinquiry.core import build_server, make_handler
from clinquiry.service import Clinquiry

# The AI layer is optional. Without the 'ai' dependencies (the MCP SDK), only the SDK-based AI tests are
# skipped; the application tests and tests/test_ai_kill_switch.py still run.
collect_ignore = [] if importlib.util.find_spec("mcp") else ["test_ai_core.py", "test_ai_adapter.py"]


@pytest.fixture()
def store(tmp_path):
    s = Clinquiry(tmp_path / "clinquiry.sqlite3")
    s.create_user("admin1", "Admin One", "admin")
    s.create_user("prov1", "Provider One", "provider")
    s.create_user("prov2", "Provider Two", "provider")
    return s


@pytest.fixture()
def patients(store):
    p1 = store.create_patient({"mrn": "T-1", "first_name": "Avery", "last_name": "Example"}, "admin1")
    p2 = store.create_patient({"mrn": "T-2", "first_name": "Blake", "last_name": "Sample"}, "admin1")
    prov1 = store.user_by_username("prov1")["user_id"]
    store.set_viewable(prov1, p1["patient_id"], True, "admin1")
    return p1, p2


@pytest.fixture()
def password():
    return secrets.token_urlsafe(16)


class Client:
    """Minimal HTTP client for the loopback test server (http.client; no URL schemes involved)."""

    def __init__(self, port: int):
        self.port = port

    def call(self, method, path, body=None, token=None, raw=None, headers=None):
        data = raw if raw is not None else (None if body is None else json.dumps(body).encode())
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            hdrs = dict(headers or {})
            if token:
                hdrs["Authorization"] = "Bearer " + token
            if data is not None:
                hdrs["Content-Type"] = "application/json"
            try:
                conn.request(method, path, body=data, headers=hdrs)
                response = conn.getresponse()
            except (BrokenPipeError, ConnectionResetError):
                return None, None, {}
            payload = response.read()
            return response.status, (json.loads(payload) if payload else None), dict(response.headers)
        finally:
            conn.close()


@pytest.fixture()
def api(store):
    server = build_server(make_handler(Handler, store), "127.0.0.1", 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    tokens = {name: store.create_token(name, role) for name, role in
              (("admin1", "admin"), ("prov1", "write"), ("prov2", "read"))}
    client = Client(server.server_address[1])
    client.tokens = tokens
    yield client
    server.shutdown()
    server.server_close()
