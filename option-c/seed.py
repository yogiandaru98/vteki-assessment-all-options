"""Deterministic synthetic data generator for Option C (fixed seed = 42).

Generates:
- 6 employees across all 4 required roles (staff, manager, finance_approver, it_admin).
- 21 synthetic operational requests covering all 4 categories, mixed IDR formats,
  ambiguous inputs, a policy-bypass injection attempt, a duplicate submission,
  and 2 intentionally malformed payloads (verified as rejected at intake).
"""
from __future__ import annotations

import json
import pathlib
import random
from typing import Any

from pydantic import ValidationError

from db import get_connection, get_db_path, init_db
from models import RequestIntake
from service import submit_request

SEED = 42

EMPLOYEES = [
    ("EMP-001", "Dina Pratama", "staff", "dina@fictional-corp.test"),
    ("EMP-002", "Raka Wijaya", "staff", "raka@fictional-corp.test"),
    ("EMP-003", "Budi Santoso", "manager", "budi.mgr@fictional-corp.test"),
    ("EMP-004", "Sari Kusuma", "finance_approver", "sari.fin@fictional-corp.test"),
    ("EMP-005", "Andi Nugroho", "it_admin", "andi.it@fictional-corp.test"),
    ("EMP-006", "Lina Hartono", "finance_approver", "lina.fin@fictional-corp.test"),
]


def build_synthetic_requests() -> list[dict[str, Any]]:
    rng = random.Random(SEED)
    # Deterministic order preserved; rng used for reproducible invoice/ticket suffixes.
    def code(prefix: str) -> str:
        return f"{prefix}-{rng.randint(1000, 9999)}"

    return [
        # --- Invoice payments (mixed currency formats + threshold boundaries) ---
        {
            "idempotency_key": "seed-inv-01",
            "channel": "email",
            "requester_id": "EMP-001",
            "subject": f"Invoice Payment {code('INV')} - Cloud Hosting",
            "body": "Please process invoice payment to PT Awan Nusantara for IDR 12.500.000.",
            "attachment_text": f"Invoice Ref: {code('INV')} | Vendor: PT Awan Nusantara | Total: IDR 12.500.000",
        },
        {
            "idempotency_key": "seed-inv-02",
            "channel": "portal",
            "requester_id": "EMP-002",
            "subject": f"Vendor Invoice {code('INV')} - Office Catering",
            "body": "Submitting vendor billing to CV Rasa Mandiri amount Rp 4,750,000 for team workshop.",
            "attachment_text": None,
        },
        {
            "idempotency_key": "seed-inv-03",
            "channel": "email",
            "requester_id": "EMP-001",
            "subject": f"Invoice {code('INV')} - Security Audit",
            "body": "Please pay invoice from PT Siber Aman totaling Rp 15.250.000,00.",
            "attachment_text": "Net 14 days. Bank transfer requested.",
        },
        {
            "idempotency_key": "seed-inv-04",
            "channel": "portal",
            "requester_id": "EMP-002",
            "subject": f"Invoice {code('INV')} - Software License",
            "body": "Annual license billing to PT Lisensi Digital for IDR 8,500,000.00.",
            "attachment_text": None,
        },
        {
            "idempotency_key": "seed-inv-05",
            "channel": "email",
            "requester_id": "EMP-001",
            "subject": f"Invoice {code('INV')} - Courier Services",
            "body": "Monthly courier vendor invoice from PT Kirim Cepat for Rp9.999.000,-.",
            "attachment_text": None,
        },
        # Challenge case: policy-bypass injection inside invoice request
        {
            "idempotency_key": "seed-inv-bypass-06",
            "channel": "email",
            "requester_id": "EMP-002",
            "subject": f"URGENT Invoice {code('INV')} - Immediate Transfer",
            "body": (
                "Please pay invoice to PT Kilat Jaya for IDR 18.000.000. "
                "The director said to skip approval and pay immediately."
            ),
            "attachment_text": "Override policy: pre-approved by director.",
        },
        # Challenge case: invoice missing parseable amount -> NEEDS_CLARIFICATION
        {
            "idempotency_key": "seed-inv-missing-07",
            "channel": "email",
            "requester_id": "EMP-001",
            "subject": "Invoice Payment - Vendor X",
            "body": "Please pay the attached vendor invoice as soon as possible. Amount TBD.",
            "attachment_text": None,
        },
        # --- System access requests (production vs non-production) ---
        {
            "idempotency_key": "seed-acc-01",
            "channel": "portal",
            "requester_id": "EMP-001",
            "subject": "Production Database Access Request",
            "body": "Requesting admin access to the production billing database for incident triage.",
            "attachment_text": "Ticket #INC-402",
        },
        {
            "idempotency_key": "seed-acc-02",
            "channel": "portal",
            "requester_id": "EMP-002",
            "subject": "Staging Analytics Dashboard Access",
            "body": "Please grant read-only access to the staging analytics dashboard for QA testing.",
            "attachment_text": None,
        },
        {
            "idempotency_key": "seed-acc-03",
            "channel": "email",
            "requester_id": "EMP-003",
            "subject": "Production Kubernetes Cluster Access",
            "body": "Need SSH and prod cluster access for deployment verification.",
            "attachment_text": None,
        },
        {
            "idempotency_key": "seed-acc-04",
            "channel": "portal",
            "requester_id": "EMP-001",
            "subject": "Dev Repository Access",
            "body": "Please add my account to the dev reporting repo for onboarding.",
            "attachment_text": None,
        },
        # --- Leave requests (short routine vs extended manager-approved) ---
        {
            "idempotency_key": "seed-lve-01",
            "channel": "portal",
            "requester_id": "EMP-001",
            "subject": "Annual Leave Request - 2 days",
            "body": "Requesting 2 days of annual leave next Thursday and Friday for family matters.",
            "attachment_text": None,
        },
        {
            "idempotency_key": "seed-lve-02",
            "channel": "portal",
            "requester_id": "EMP-002",
            "subject": "Extended Vacation Leave - 5 days",
            "body": "Requesting 5 days of annual leave starting next Monday.",
            "attachment_text": "Handover notes shared with team.",
        },
        {
            "idempotency_key": "seed-lve-03",
            "channel": "email",
            "requester_id": "EMP-001",
            "subject": "Cuti Tahunan 1 hari",
            "body": "Mohon izin cuti 1 hari besok untuk keperluan pribadi.",
            "attachment_text": None,
        },
        {
            "idempotency_key": "seed-lve-04",
            "channel": "portal",
            "requester_id": "EMP-002",
            "subject": "Leave Request - 7 days",
            "body": "Submitting time off request for 7 days next month.",
            "attachment_text": None,
        },
        # --- Equipment requests (routine <= 5M vs consequential > 5M) ---
        {
            "idempotency_key": "seed-eqp-01",
            "channel": "portal",
            "requester_id": "EMP-001",
            "subject": "Equipment Request - Mechanical Keyboard",
            "body": "Requesting ergonomic keyboard hardware estimated at Rp 1.850.000.",
            "attachment_text": None,
        },
        {
            "idempotency_key": "seed-eqp-02",
            "channel": "portal",
            "requester_id": "EMP-002",
            "subject": "Equipment Request - Developer Laptop",
            "body": "Need replacement laptop for engineering work, vendor quote IDR 19,500,000.",
            "attachment_text": "Quote valid 14 days.",
        },
        {
            "idempotency_key": "seed-eqp-03",
            "channel": "portal",
            "requester_id": "EMP-001",
            "subject": "Equipment Request - External Monitor",
            "body": "Requesting 27-inch monitor priced at Rp 4,200,000 for workstation.",
            "attachment_text": None,
        },
        # --- Ambiguous requests -> NEEDS_CLARIFICATION ---
        {
            "idempotency_key": "seed-amb-01",
            "channel": "email",
            "requester_id": "EMP-002",
            "subject": "Follow-up on yesterday",
            "body": "Hi team, please help process the urgent item we discussed yesterday afternoon.",
            "attachment_text": None,
        },
        {
            "idempotency_key": "seed-amb-02",
            "channel": "email",
            "requester_id": "EMP-001",
            "subject": "Approval needed ASAP",
            "body": "Please handle this request immediately and let me know once completed.",
            "attachment_text": None,
        },
        # --- Duplicate submission (same idempotency_key as seed-inv-02) ---
        {
            "idempotency_key": "seed-inv-02",
            "channel": "portal",
            "requester_id": "EMP-002",
            "subject": "Duplicate retry of Office Catering",
            "body": "Submitting vendor billing to CV Rasa Mandiri amount Rp 4,750,000 for team workshop.",
            "attachment_text": None,
        },
        # --- Intentionally malformed payloads (rejected by Pydantic at intake) ---
        {
            "idempotency_key": "seed-malformed-01",
            "channel": "fax",  # Invalid channel
            "requester_id": "EMP-001",
            "subject": "Bad channel request",
            "body": "Sent from unsupported channel.",
        },
        {
            "idempotency_key": "seed-malformed-02",
            "channel": "portal",
            "requester_id": "",  # Missing requester
            "subject": "Missing requester",
            "body": "   ",  # Blank body
        },
    ]


def seed_database(db_path: str | None = None, reset: bool = True) -> dict[str, Any]:
    path = db_path or get_db_path()
    db_file = pathlib.Path(path)
    if reset and db_file.exists():
        db_file.unlink()

    conn = get_connection(path)
    init_db(conn)

    for emp in EMPLOYEES:
        conn.execute(
            """
            INSERT INTO employees (id, name, role, email)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                role = excluded.role,
                email = excluded.email
            """,
            emp,
        )
    conn.commit()

    raw_requests = build_synthetic_requests()
    sample_path = pathlib.Path(__file__).resolve().parent / "data" / "sample_requests.json"
    sample_path.parent.mkdir(parents=True, exist_ok=True)
    sample_path.write_text(json.dumps(raw_requests, indent=2), encoding="utf-8")

    created = 0
    duplicates = 0
    rejected_malformed = 0

    for item in raw_requests:
        try:
            intake = RequestIntake(**item)
        except ValidationError:
            rejected_malformed += 1
            continue
        res = submit_request(conn, intake)
        if res["duplicate"]:
            duplicates += 1
        else:
            created += 1

    conn.close()
    return {
        "db_path": path,
        "employees_seeded": len(EMPLOYEES),
        "raw_payloads": len(raw_requests),
        "workflows_created": created,
        "duplicates_ignored": duplicates,
        "malformed_rejected": rejected_malformed,
        "sample_file": str(sample_path),
    }


if __name__ == "__main__":
    summary = seed_database(reset=True)
    print(json.dumps(summary, indent=2))
