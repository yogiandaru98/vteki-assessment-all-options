"""Deterministic synthetic data generator for Option D (fixed seed = 42).

Generates 4 synthetic CSV sources in `option-d/data/sources/`:
1. `crm_customers.csv` — access_scope=all_staff, missing description; contains direct PII
   (full_name, email, phone_number), quasi-identifiers (date_of_birth, postal_code),
   ambiguous free-text `support_notes` (25% contain embedded emails), and uninformative `attr_7` (valid NIK).
2. `hr_employees.csv` — access_scope=restricted_hr, complete metadata; contains employee_name,
   work_email, uninformative `col_x` (valid NIK), salary_idr, bank_account_no, birth_date, postal_code.
3. `orders.csv` — access_scope=all_staff, MISSING owner; contains FALSE-POSITIVE 16-digit `order_number`
   (NOT valid Indonesian NIK), plus uninformative `field_9` containing customer phone numbers, and
   ambiguous `delivery_notes` (20% contain embedded phone numbers).
4. `app_logs.csv` — access_scope=engineering, MISSING owner AND description; contains `message`
   free-text logs where 18% accidentally logged raw email addresses.

Registers and scans all 4 sources into SQLite WITHOUT storing any raw sensitive values.
"""
from __future__ import annotations

import csv
import json
import pathlib
import random
from typing import Any

from db import get_connection, get_db_path, init_db
from models import DataSourceCreate
from service import register_source, scan_source

SEED = 42

FIRST_NAMES = ["Adi", "Bima", "Citra", "Dewi", "Eko", "Fajar", "Gita", "Hendra", "Indah", "Joko", "Lina", "Maya"]
LAST_NAMES = ["Pratama", "Wijaya", "Santoso", "Kusuma", "Nugroho", "Hartono", "Saputra", "Lestari", "Wibowo", "Sari"]
PROVINCES = ["18", "31", "32", "33", "35", "36", "51", "73"]


def _make_synthetic_nik(rng: random.Random) -> str:
    """Create a structurally valid synthetic Indonesian 16-digit NIK (fictional data only)."""
    prov = rng.choice(PROVINCES)
    regency = f"{rng.randint(1, 20):02d}"
    district = f"{rng.randint(1, 15):02d}"
    day = rng.randint(1, 28)
    if rng.random() < 0.5:
        day += 40  # Female NIK encoding
    month = rng.randint(1, 12)
    year = rng.randint(75, 99)
    serial = f"{rng.randint(1, 9999):04d}"
    return f"{prov}{regency}{district}{day:02d}{month:02d}{year:02d}{serial}"


def _make_non_nik_order_16(idx: int) -> str:
    """Create a 16-digit order ID that deliberately fails Indonesian NIK province & DDMMYY checks."""
    # Starts with '99' (invalid province) and uses day='39'/month='19' (invalid date)
    return f"9900203919{idx:06d}"


def _make_synthetic_phone(rng: random.Random) -> str:
    prefix = rng.choice(["0812", "0813", "0857", "0821", "+62812"])
    return f"{prefix}{rng.randint(10000000, 99999999)}"


def generate_synthetic_sources(sources_dir: pathlib.Path) -> list[dict[str, Any]]:
    rng = random.Random(SEED)
    sources_dir.mkdir(parents=True, exist_ok=True)

    # 1. CRM Customers (50 rows)
    crm_rows = []
    for i in range(1, 51):
        fn = FIRST_NAMES[(i * 3) % len(FIRST_NAMES)]
        ln = LAST_NAMES[(i * 5) % len(LAST_NAMES)]
        full_name = f"{fn} {ln}"
        email = f"{fn.lower()}.{ln.lower()}.{i}@synth-mail.test"
        phone = _make_synthetic_phone(rng)
        dob = f"{rng.randint(1975, 2001)}-{rng.randint(1,12):02d}-{rng.randint(1,28):02d}"
        postal = f"{rng.randint(10110, 60299)}"
        nik = _make_synthetic_nik(rng)
        if i % 4 == 0:
            notes = f"Customer asked to resend receipt to backup contact {fn.lower()}.alt{i}@synth-mail.test ASAP."
        else:
            notes = rng.choice([
                "Verified account onboarding completed.",
                "Requested loyalty tier information.",
                "Standard inquiry resolved via chat.",
            ])
        crm_rows.append(
            {
                "customer_id": f"CUST-{i:04d}",
                "full_name": full_name,
                "email": email,
                "phone_number": phone,
                "date_of_birth": dob,
                "postal_code": postal,
                "attr_7": nik,  # Uninformative column name hiding restricted NIK!
                "support_notes": notes,  # Ambiguous free-text occasionally containing emails
            }
        )

    # 2. HR Employees (30 rows)
    hr_rows = []
    depts = ["engineering", "finance", "operations", "compliance", "product"]
    for i in range(1, 31):
        fn = FIRST_NAMES[(i * 2) % len(FIRST_NAMES)]
        ln = LAST_NAMES[(i * 7) % len(LAST_NAMES)]
        hr_rows.append(
            {
                "emp_id": f"EMP-{i:03d}",
                "employee_name": f"{fn} {ln}",
                "work_email": f"{fn.lower()}.{ln.lower()}.emp{i}@fictional-corp.test",
                "department": depts[i % len(depts)],
                "birth_date": f"{rng.randint(1978, 2000)}-{rng.randint(1,12):02d}-{rng.randint(1,28):02d}",
                "postal_code": f"{rng.randint(10110, 40199)}",
                "col_x": _make_synthetic_nik(rng),  # Uninformative column name hiding NIK!
                "salary_idr": str(rng.randint(9, 28) * 1_000_000),
                "bank_account_no": f"1400{rng.randint(10000000, 99999999)}",
            }
        )

    # 3. Orders (60 rows) — includes 16-digit false-positive order_number + uninformative field_9
    order_rows = []
    for i in range(1, 61):
        phone = _make_synthetic_phone(rng)
        if i % 5 == 0:
            deliv = f"Leave package at lobby; call recipient at {_make_synthetic_phone(rng)} on arrival."
        else:
            deliv = rng.choice(["Standard weekday delivery.", "Fragile packaging requested.", "No special instructions."])
        order_rows.append(
            {
                "order_number": _make_non_nik_order_16(i),  # 16-digit FALSE POSITIVE trap (not NIK!)
                "customer_ref": f"CUST-{((i - 1) % 50) + 1:04d}",
                "order_date": f"2026-11-{((i - 1) % 28) + 1:02d}",
                "amount_idr": str(rng.randint(50, 2500) * 1000),
                "field_9": phone,  # Uninformative column name hiding phone number!
                "delivery_notes": deliv,
            }
        )

    # 4. Application Logs (50 rows) — occasional leaked email in free-text log message
    log_rows = []
    services = ["auth-api", "wallet-checkout", "notification-worker", "profile-svc"]
    for i in range(1, 51):
        if i % 6 == 0:
            msg = f"WARN password reset email retry queued for user_leak_{i}@synth-mail.test after SMTP 421"
        else:
            msg = rng.choice([
                "INFO healthcheck OK latency_ms=14",
                "INFO batch job completed processed=120",
                "WARN upstream timeout retrying attempt=2",
                "INFO cache refresh completed ttl=300",
            ])
        log_rows.append(
            {
                "log_id": f"LOG-{i:04d}",
                "timestamp": f"2026-11-15T08:{i % 60:02d}:00Z",
                "level": "WARN" if "WARN" in msg else "INFO",
                "service_name": services[i % len(services)],
                "message": msg,
            }
        )

    def write_csv(name: str, rows: list[dict[str, Any]]) -> str:
        path = sources_dir / name
        with path.open("w", encoding="utf-8", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
            writer.writeheader()
            writer.writerows(rows)
        return f"data/sources/{name}"

    crm_rel = write_csv("crm_customers.csv", crm_rows)
    hr_rel = write_csv("hr_employees.csv", hr_rows)
    ord_rel = write_csv("orders.csv", order_rows)
    log_rel = write_csv("app_logs.csv", log_rows)

    # Source registry metadata — deliberately contains missing owner / missing description
    return [
        {
            "source_code": "SRC-CRM",
            "name": "Customer CRM Export",
            "source_type": "crm",
            "file_path": crm_rel,
            "access_scope": "all_staff",  # Triggers restricted/confidential exposure policy!
            "owner": "growth-ops@fictional-corp.test",
            "description": None,  # Deliberately missing description
        },
        {
            "source_code": "SRC-HR",
            "name": "HR Employee Master Records",
            "source_type": "hr",
            "file_path": hr_rel,
            "access_scope": "restricted_hr",
            "owner": "people-ops@fictional-corp.test",
            "description": "Core employee directory and payroll records restricted to HR.",
        },
        {
            "source_code": "SRC-ORDERS",
            "name": "E-Commerce Orders Table",
            "source_type": "orders",
            "file_path": ord_rel,
            "access_scope": "all_staff",
            "owner": None,  # Deliberately missing owner!
            "description": "Customer order ledger with 16-digit order reference numbers and delivery notes.",
        },
        {
            "source_code": "SRC-LOGS",
            "name": "Application Runtime Logs",
            "source_type": "logs",
            "file_path": log_rel,
            "access_scope": "engineering",
            "owner": None,  # Deliberately missing owner AND description!
            "description": None,
        },
    ]


def seed_database(db_path: str | None = None, reset: bool = True) -> dict[str, Any]:
    path = db_path or get_db_path()
    sources_dir = pathlib.Path(__file__).resolve().parent / "data" / "sources"
    registry_specs = generate_synthetic_sources(sources_dir)

    db_file = pathlib.Path(path)
    if reset and db_file.exists():
        db_file.unlink()

    conn = get_connection(path)
    init_db(conn)

    scanned_summaries = []
    for spec in registry_specs:
        register_source(conn, DataSourceCreate(**spec))
        detail = scan_source(conn, spec["source_code"])
        scanned_summaries.append(
            {
                "source_code": detail["source"]["source_code"],
                "access_scope": detail["source"]["access_scope"],
                "owner": detail["source"]["owner"],
                "description": detail["source"]["description"],
                "row_count": detail["source"]["row_count"],
                "highest_sensitivity": detail["source"]["highest_sensitivity"],
                "findings_count": len(detail["findings"]),
                "violations_count": len(detail["policy_violations"]),
            }
        )

    conn.close()
    return {
        "seed": SEED,
        "db_path": path,
        "sources_registered_and_scanned": len(scanned_summaries),
        "sources": scanned_summaries,
    }


if __name__ == "__main__":
    summary = seed_database(reset=True)
    print(json.dumps(summary, indent=2))
