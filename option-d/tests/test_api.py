"""FastAPI HTTP & UI integration tests for Option D (executed locally via pytest)."""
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
    db_path = str(tmp_path / "option_d_api.db")
    os.environ["OPTION_D_DB_PATH"] = db_path
    seed_database(db_path=db_path, reset=True)
    return TestClient(app)


def test_api_sources_findings_review_and_ui(tmp_path):
    client = make_client(tmp_path)
    assert client.get("/api/health").status_code == 200

    sources = client.get("/api/sources").json()
    assert sources["count"] == 4

    findings = client.get("/api/findings").json()["findings"]
    assert len(findings) >= 10

    fid = findings[0]["id"]
    rev = client.post(
        f"/api/findings/{fid}/review",
        json={
            "reviewer_id": "dpo-lead",
            "action": "confirm",
            "note": "Confirmed via API test",
        },
    )
    assert rev.status_code == 200
    assert rev.json()["finding"]["status"] == "confirmed"
    assert len(rev.json()["audit_logs"]) == 1

    ui = client.get("/")
    assert ui.status_code == 200
    assert "Zero Raw PII Storage" in ui.text
