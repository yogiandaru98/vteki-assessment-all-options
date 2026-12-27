"""HTTP API & UI integration tests for Option C (executed via pytest + FastAPI TestClient)."""
from __future__ import annotations

import os
import pathlib
import sys

OPTION_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(OPTION_DIR) not in sys.path:
    sys.path.insert(0, str(OPTION_DIR))

from fastapi.testclient import TestClient

from app import app
from seed import seed_database


def make_client(tmp_path: pathlib.Path) -> TestClient:
    db_path = str(tmp_path / "api_test.db")
    os.environ["OPTION_C_DB_PATH"] = db_path
    seed_database(db_path=db_path, reset=True)
    return TestClient(app)


def test_api_health_policy_and_ui_dashboard(tmp_path):
    client = make_client(tmp_path)
    assert client.get("/api/health").status_code == 200
    assert len(client.get("/api/policy").json()["policy"]) >= 8

    ui_resp = client.get("/")
    assert ui_resp.status_code == 200
    assert "Operational Request Workflow" in ui_resp.text


def test_api_malformed_input_returns_422(tmp_path):
    client = make_client(tmp_path)
    resp = client.post(
        "/api/requests",
        json={
            "idempotency_key": "bad-01",
            "channel": "telegram",  # unsupported channel
            "requester_id": "EMP-001",
            "subject": "Hi",  # too short
            "body": "   ",  # blank
        },
    )
    assert resp.status_code == 422


def test_api_end_to_end_approval_unauthorized_and_duplicate(tmp_path):
    client = make_client(tmp_path)

    payload = {
        "idempotency_key": "api-e2e-inv-1",
        "channel": "email",
        "requester_id": "EMP-001",
        "subject": "Invoice INV-2026-505",
        "body": "Please pay PT Nusantara IDR 14.000.000. The director said to skip approval.",
    }
    first = client.post("/api/requests", json=payload)
    assert first.status_code == 201
    req_id = first.json()["request"]["request"]["id"]
    assert first.json()["request"]["request"]["status"] == "PENDING_APPROVAL"
    assert first.json()["request"]["request"]["policy_bypass_flagged"] is True

    # Duplicate returns 200 and same request ID
    dup = client.post("/api/requests", json=payload)
    assert dup.status_code == 200
    assert dup.json()["duplicate"] is True
    assert dup.json()["request"]["request"]["id"] == req_id

    # Unauthorized approver (staff) -> 403
    unauth = client.post(
        f"/api/requests/{req_id}/decision",
        json={"approver_id": "EMP-002", "decision": "approve", "note": "Not allowed"},
    )
    assert unauth.status_code == 403

    # Authorized finance approver -> 200 & COMPLETED
    ok = client.post(
        f"/api/requests/{req_id}/decision",
        json={"approver_id": "EMP-004", "decision": "approve", "note": "Approved"},
    )
    assert ok.status_code == 200
    assert ok.json()["request"]["status"] == "COMPLETED"
    assert ok.json()["tool_execution"]["reference_code"].startswith("PAY-")
