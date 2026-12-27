"""FastAPI HTTP & UI integration tests for Option A (executed locally via pytest)."""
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
from service import DEFAULT_AS_OF


def make_client(tmp_path: pathlib.Path) -> TestClient:
    db_path = str(tmp_path / "option_a_api.db")
    os.environ["OPTION_A_DB_PATH"] = db_path
    seed_database(db_path=db_path, reset=True)
    return TestClient(app)


def test_api_queue_customer_quarantine_and_ui(tmp_path):
    client = make_client(tmp_path)
    assert client.get("/api/health").status_code == 200

    q = client.get(f"/api/queue?as_of={DEFAULT_AS_OF}&limit=20&method=rule")
    assert q.status_code == 200
    body = q.json()
    assert len(body["queue"]) == 20
    assert body["method_version"] == "rule-v1.0"

    top_cid = body["queue"][0]["customer_id"]
    detail = client.get(f"/api/customers/{top_cid}?as_of={DEFAULT_AS_OF}")
    assert detail.status_code == 200
    assert detail.json()["customer"]["customer_id"] == top_cid

    # Unknown customer -> 404
    assert client.get(f"/api/customers/CUST-9999?as_of={DEFAULT_AS_OF}").status_code == 404

    # Invalid as_of -> 422
    assert client.get("/api/queue?as_of=invalid-date").status_code == 422

    # Quarantine & UI
    assert client.get("/api/quarantine").json()["total_quarantined"] >= 10
    ui = client.get("/")
    assert ui.status_code == 200
    assert "Fraud &amp; Risk Investigation Queue" in ui.text
