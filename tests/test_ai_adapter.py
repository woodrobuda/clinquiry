# Copyright 2026 Roy Woods
"""Clinquiry AI adapter: read-only enforcement, Clinquiry visibility rules, masking. Synthetic data only."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from starlette.testclient import TestClient

from clinquiry.ai.__main__ import main as ai_main
from clinquiry.ai.adapter import build
from clinquiry.ai.killswitch import EXIT_DISABLED, AIDisabledError
from clinquiry.ai.tools import Principal, ToolError
from clinquiry.ai.web import create_app
from clinquiry.service import Clinquiry

ADMIN = Principal("app:admin1", "analyst", "test")
PROV1 = Principal("app:prov1", "analyst", "test")
PROV2 = Principal("prov2", "analyst", "test")
STRANGER = Principal("someone-else", "analyst", "test")
VIEWER = Principal("viewer", "viewer", "test")


@pytest.fixture(autouse=True)
def _ai_enabled(monkeypatch: pytest.MonkeyPatch) -> None:
    """These tests exercise the enabled layer; the disabled default is tested below and in test_ai_kill_switch.py."""
    monkeypatch.setenv("REPO_AI_ENABLED", "1")
    monkeypatch.delenv("REPO_AI_DISABLED", raising=False)


@pytest.fixture
def seeded(tmp_path: Path) -> dict[str, Any]:
    path = tmp_path / "clinquiry.sqlite3"
    store = Clinquiry(path)
    store.create_user("admin1", "Admin One", "admin")
    store.create_user("prov1", "Provider One", "provider")
    store.create_user("prov2", "Provider Two", "provider")
    p1 = store.create_patient(
        {
            "mrn": "T-1001",
            "first_name": "Avery",
            "last_name": "Example",
            "birth_date": "1980-02-03",
            "phone": "555-201-3344",
        },
        "admin1",
    )
    p2 = store.create_patient({"mrn": "T-1002", "first_name": "Blake", "last_name": "Sample"}, "admin1")
    store.set_viewable(store.user_by_username("prov1")["user_id"], p1["patient_id"], True, "admin1")
    store.add_record(
        p1["patient_id"],
        {
            "record_type": "lab",
            "title": "CBC",
            "occurred_at": "2026-01-02T10:00:00",
            "payload": {"hemoglobin": "13.1 g/dL"},
        },
        "admin1",
    )
    store.add_appointment(
        {"patient_id": p1["patient_id"], "starts_at": "2026-02-01T09:00:00", "department": "Cardiology"}, "admin1"
    )
    token = store.create_token("prov1", "read")
    env = {
        "REPO_AI_ENABLED": "1",
        "CLINQUIRY_DATABASE": str(path),
        "REPO_AI_AUDIT_LOG": str(tmp_path / "ai-audit.jsonl"),
    }
    return {"path": path, "p1": p1["patient_id"], "p2": p2["patient_id"], "env": env, "token": token}


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_tools_mask_and_do_not_write(seeded: dict[str, Any]) -> None:
    before = _digest(seeded["path"])
    reg = build(seeded["env"]).registry
    summary = reg.call(VIEWER, "directory_summary", {})
    assert summary["patients"] == 2 and summary["records_by_type"] == {"lab": 1}
    assert "lab" in reg.call(VIEWER, "reference_data", {})["record_types"]
    stats = reg.call(VIEWER, "appointment_stats", {"from_date": "2026-01-01", "to_date": "2026-12-31"})
    assert stats["rows"][0]["department"] == "Cardiology"
    found = reg.call(ADMIN, "search_patients", {"last_name_prefix": "Exa"})
    assert found == [
        {
            "patient_id": seeded["p1"],
            "initials": "A.E.",
            "mrn_hint": "…01",
            "birth_year": "1980",
            "sex": "",
            "language": "",
            "state": "",
        }
    ]
    overview = reg.call(PROV1, "patient_overview", {"patient_id": seeded["p1"]})
    assert overview["records"][0]["record_type"] == "lab" and overview["caution_flags_set"] == 0
    index = reg.call(PROV1, "list_record_index", {"patient_id": seeded["p1"], "record_type": "lab"})
    assert index[0]["title"] == "CBC" and index[0]["payload_fields"] == ["hemoglobin"]
    text = json.dumps([summary, found, overview, index])
    for secret in ("Avery", "Example", "T-1001", "555-201-3344", "13.1", "1980-02-03"):
        assert secret not in text
    assert _digest(seeded["path"]) == before


def test_visibility_rules_are_enforced(seeded: dict[str, Any]) -> None:
    reg = build(seeded["env"]).registry
    assert reg.call(PROV1, "search_patients", {"last_name_prefix": "S"}) == []
    assert len(reg.call(ADMIN, "search_patients", {"last_name_prefix": "S"})) == 1
    for who in (PROV1, PROV2):
        with pytest.raises(ToolError, match="not visible"):
            reg.call(who, "patient_overview", {"patient_id": seeded["p2"]})
    with pytest.raises(ToolError, match="not visible"):
        reg.call(PROV1, "patient_overview", {"patient_id": 999})
    with pytest.raises(ToolError, match="active Clinquiry user"):
        reg.call(STRANGER, "patient_overview", {"patient_id": seeded["p1"]})
    with pytest.raises(ToolError, match="analyst"):
        reg.call(VIEWER, "list_record_index", {"patient_id": seeded["p1"]})
    with pytest.raises(ToolError, match="mrn or last_name_prefix"):
        reg.call(ADMIN, "search_patients", {})
    assert reg.call(ADMIN, "search_patients", {"last_name_prefix": "%"}) == []
    assert reg.call(ADMIN, "search_patients", {"mrn": "T-1002"})[0]["patient_id"] == seeded["p2"]


def test_app_token_and_entry_point(
    seeded: dict[str, Any], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    client = TestClient(create_app(build(seeded["env"])), base_url="http://127.0.0.1")
    headers = {"Authorization": f"Bearer {seeded['token']}"}
    assert client.get("/api/tools", headers=headers).json()["principal"] == "app:prov1"
    denied = client.post("/api/tools/patient_overview", headers=headers, json={"patient_id": seeded["p1"]})
    assert denied.status_code == 403  # app 'read' tokens map to the AI viewer role
    for key, value in seeded["env"].items():
        monkeypatch.setenv(key, value)
    assert ai_main(["tools"]) == 0
    assert "list_record_index" in capsys.readouterr().out


@pytest.mark.parametrize(
    "env",
    [
        {},
        {
            "REPO_AI_ENABLED": "1",
            "REPO_AI_DISABLED": "1",
            "REPO_AI_BASE_URL": "http://127.0.0.1:9/v1",
            "REPO_AI_MODEL": "m",
        },
    ],
)
def test_kill_switch_stops_adapter_before_database(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], env: dict[str, str]
) -> None:
    missing = tmp_path / "never-opened.sqlite3"
    with pytest.raises(AIDisabledError):
        build({**env, "CLINQUIRY_DATABASE": str(missing)})
    monkeypatch.delenv("REPO_AI_ENABLED")
    monkeypatch.setenv("CLINQUIRY_DATABASE", str(missing))
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    for argv in (["mcp"], ["web"], ["tools"]):
        assert ai_main(argv) == EXIT_DISABLED
    assert "AI access is disabled" in capsys.readouterr().err
    assert not missing.exists()
