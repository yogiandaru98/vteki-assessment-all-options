"""Deterministic synthetic digital-wallet dataset generator for Option A (seed = 42).

Generates 5 raw CSV files in `option-a/data/raw/`:
- customers.csv (~240 customers + messy IDs + duplicates + quarantined malformed rows)
- devices.csv (personal devices, 6 legitimate family-shared devices, 3 suspicious fraud-ring devices)
- login_events.csv (2 months of activity + mixed timestamp formats + post-as_of events + bad rows)
- transactions.csv (2 months of activity + mixed timestamp formats + post-as_of events + bad rows)
- reviewed_outcomes.csv (~36 scarce manual reviews post-dated AFTER 2026-11-15 & biased toward legacy_blocked)

Then runs idempotent ingestion into SQLite (`data/option_a.db`).
"""
from __future__ import annotations

import csv
import json
import pathlib
import random
from datetime import datetime, timedelta, timezone
from typing import Any

from db import get_connection, get_db_path, init_db
from service import ingest_raw_directory

SEED = 42
START_DT = datetime(2026, 9, 15, 0, 0, 0, tzinfo=timezone.utc)
AS_OF_DT = datetime(2026, 11, 15, 8, 0, 0, tzinfo=timezone.utc)

FIRST_NAMES = [
    "Adi", "Bima", "Citra", "Dewi", "Eko", "Fajar", "Gita", "Hendra", "Indah", "Joko",
    "Kartika", "Lukman", "Maya", "Nadia", "Oki", "Putri", "Rama", "Sinta", "Taufik", "Utami",
]
LAST_NAMES = [
    "Pratama", "Wijaya", "Santoso", "Kusuma", "Nugroho", "Hartono", "Saputra", "Lestari",
    "Hidayat", "Wibowo", "Setiawan", "Rahmawati", "Gunawan", "Permata", "Mahendra", "Sari",
]
MERCHANTS = ["groceries", "utilities", "food_delivery", "transport", "ecommerce", "digital_voucher", "electronics"]


def _fmt_ts(dt: datetime, rng: random.Random) -> str:
    """Deliberately emit at least 3 mixed timestamp formats."""
    choice = rng.randint(0, 2)
    if choice == 0:
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    if choice == 1:
        return dt.strftime("%d/%m/%Y %H:%M:%S")
    return dt.strftime("%Y/%m/%d %H:%M:%S")


def _messy_id(canonical: str, rng: random.Random) -> str:
    """Occasionally emit inconsistent formatting that canonical normalization must unify."""
    if rng.random() > 0.14:
        return canonical
    parts = canonical.split("-")
    if len(parts) == 2 and parts[1].isdigit():
        prefix, num = parts[0], int(parts[1])
        variant = rng.randint(0, 3)
        if variant == 0:
            return f" {prefix.lower()}_{num} "
        if variant == 1:
            return f"{prefix}-{num}"
        if variant == 2:
            return f"{prefix.lower()}-{parts[1]}"
        return f"{prefix}{parts[1]}"
    return f" {canonical.lower().replace('-', '_')} "


def generate_raw_csvs(raw_dir: pathlib.Path) -> dict[str, int]:
    rng = random.Random(SEED)
    raw_dir.mkdir(parents=True, exist_ok=True)

    customers_rows: list[dict[str, Any]] = []
    devices_rows: list[dict[str, Any]] = []
    login_rows: list[dict[str, Any]] = []
    tx_rows: list[dict[str, Any]] = []
    review_rows: list[dict[str, Any]] = []

    login_seq = 1
    tx_seq = 1

    def add_login(cid: str, did: str, dt: datetime, success: int, country: str = "ID") -> None:
        nonlocal login_seq
        login_rows.append(
            {
                "login_id": _messy_id(f"LOG-{login_seq:05d}", rng),
                "customer_id": _messy_id(cid, rng),
                "device_id": _messy_id(did, rng),
                "event_ts": _fmt_ts(dt, rng),
                "success": str(success),
                "ip_country": country,
            }
        )
        login_seq += 1

    def add_tx(cid: str, did: str, dt: datetime, tx_type: str, amount: int, merchant: str) -> None:
        nonlocal tx_seq
        tx_rows.append(
            {
                "tx_id": _messy_id(f"TX-{tx_seq:05d}", rng),
                "customer_id": _messy_id(cid, rng),
                "device_id": _messy_id(did, rng),
                "event_ts": _fmt_ts(dt, rng),
                "tx_type": tx_type,
                "amount_idr": str(amount),
                "merchant_category": merchant,
            }
        )
        tx_seq += 1

    # Shared devices: 6 legitimate family devices + 3 suspicious fraud-ring devices
    family_devices = [f"DEV-FAM-{i:02d}" for i in range(1, 7)]
    ring_devices = [f"DEV-RING-{i:02d}" for i in range(1, 4)]

    for did in family_devices:
        devices_rows.append(
            {
                "device_id": did,
                "device_type": "tablet" if rng.random() < 0.5 else "mobile",
                "os_family": "android",
                "first_seen_at": _fmt_ts(START_DT - timedelta(days=90), rng),
            }
        )
    for did in ring_devices:
        devices_rows.append(
            {
                "device_id": did,
                "device_type": "mobile",
                "os_family": "android",
                "first_seen_at": _fmt_ts(AS_OF_DT - timedelta(days=10), rng),
            }
        )

    dev_seq = 1
    cohort_by_cid: dict[str, str] = {}
    legacy_by_cid: dict[str, int] = {}

    # 240 customers total:
    # 1..185: normal users
    # 186..203: 18 legitimate family-shared device users (6 families x 3)
    # 204..224: 21 suspicious fraud-ring users (3 rings x 7)
    # 225..240: 16 account-takeover / velocity suspects
    for idx in range(1, 241):
        cid = f"CUST-{idx:04d}"
        full_name = f"{FIRST_NAMES[(idx * 3) % len(FIRST_NAMES)]} {LAST_NAMES[(idx * 5) % len(LAST_NAMES)]} {idx}"

        if idx <= 185:
            cohort = "normal"
            created_dt = START_DT - timedelta(days=rng.randint(15, 220))
            kyc = rng.choice(["verified", "verified", "premium", "basic"])
            legacy_blocked = 1 if rng.random() < 0.04 else 0
            did = f"DEV-{dev_seq:04d}"
            dev_seq += 1
            devices_rows.append(
                {
                    "device_id": did,
                    "device_type": "mobile",
                    "os_family": rng.choice(["android", "ios"]),
                    "first_seen_at": _fmt_ts(created_dt, rng),
                }
            )
            # Steady normal activity across 2 months
            for _ in range(rng.randint(4, 7)):
                dt = START_DT + timedelta(hours=rng.randint(1, 60 * 24))
                if dt <= AS_OF_DT:
                    add_login(cid, did, dt, success=1)
                    if rng.random() < 0.85:
                        ttype = rng.choice(["top_up", "purchase", "purchase"])
                        amt = rng.randint(50_000, 450_000) if ttype == "purchase" else rng.randint(150_000, 750_000)
                        add_tx(cid, did, dt + timedelta(minutes=5), ttype, amt, rng.choice(MERCHANTS[:5]))
            # Occasional benign single failed login
            if rng.random() < 0.12:
                add_login(cid, did, AS_OF_DT - timedelta(hours=rng.randint(2, 20)), success=0)

        elif idx <= 203:
            cohort = "family_shared"
            fam_idx = (idx - 186) // 3
            did = family_devices[fam_idx]
            created_dt = START_DT - timedelta(days=rng.randint(60, 180))
            kyc = "verified"
            # Legacy rule wrongly blocked half of family-shared accounts (false positives!)
            legacy_blocked = 1 if (idx % 2 == 0) else 0
            for _ in range(rng.randint(5, 8)):
                dt = START_DT + timedelta(hours=rng.randint(1, 60 * 24))
                if dt <= AS_OF_DT:
                    add_login(cid, did, dt, success=1)
                    ttype = rng.choice(["top_up", "purchase", "purchase"])
                    amt = rng.randint(60_000, 380_000) if ttype == "purchase" else rng.randint(200_000, 600_000)
                    add_tx(cid, did, dt + timedelta(minutes=8), ttype, amt, rng.choice(["groceries", "utilities", "food_delivery"]))

        elif idx <= 224:
            cohort = "fraud_ring"
            ring_idx = (idx - 204) // 7
            did = ring_devices[ring_idx]
            created_dt = AS_OF_DT - timedelta(days=rng.randint(2, 9))
            kyc = "basic"
            # Legacy rule caught only ~50% of ring accounts
            legacy_blocked = 1 if (idx % 2 == 0) else 0
            # Rapid small top-ups within 24h before as_of
            base_t = AS_OF_DT - timedelta(hours=rng.randint(6, 18))
            add_login(cid, did, base_t - timedelta(minutes=15), success=1)
            for k in range(rng.randint(4, 6)):
                add_tx(cid, did, base_t + timedelta(minutes=k * 7), "top_up", rng.randint(20_000, 85_000), "wallet_topup")
            # Followed by high-value cash-out purchase/transfer
            add_tx(cid, did, base_t + timedelta(hours=2), "transfer", rng.randint(2_600_000, 6_500_000), "digital_voucher")

        else:
            cohort = "ato_velocity"
            created_dt = START_DT - timedelta(days=rng.randint(45, 160))
            kyc = "verified"
            legacy_blocked = 1 if (idx % 3 == 0) else 0
            # Normal historical device + normal small spending
            home_did = f"DEV-{dev_seq:04d}"
            dev_seq += 1
            devices_rows.append(
                {
                    "device_id": home_did,
                    "device_type": "mobile",
                    "os_family": "ios",
                    "first_seen_at": _fmt_ts(created_dt, rng),
                }
            )
            for d_off in (5, 4, 3, 2):
                hist_dt = AS_OF_DT - timedelta(days=d_off, hours=3)
                add_login(cid, home_did, hist_dt, success=1)
                add_tx(cid, home_did, hist_dt + timedelta(minutes=10), "purchase", rng.randint(80_000, 180_000), "groceries")

            # New suspicious device appears in last 24h -> failed login burst -> high-value purchase
            atk_did = f"DEV-{dev_seq:04d}"
            dev_seq += 1
            atk_start = AS_OF_DT - timedelta(hours=rng.randint(5, 16))
            devices_rows.append(
                {
                    "device_id": atk_did,
                    "device_type": "mobile",
                    "os_family": "android",
                    "first_seen_at": _fmt_ts(atk_start - timedelta(minutes=30), rng),
                }
            )
            for f_i in range(rng.randint(3, 5)):
                add_login(cid, atk_did, atk_start + timedelta(minutes=f_i * 4), success=0, country="SG")
            add_login(cid, atk_did, atk_start + timedelta(minutes=25), success=1, country="SG")
            add_tx(cid, atk_did, atk_start + timedelta(minutes=40), "purchase", rng.randint(3_200_000, 8_000_000), "electronics")

        cohort_by_cid[cid] = cohort
        legacy_by_cid[cid] = legacy_blocked
        customers_rows.append(
            {
                "customer_id": _messy_id(cid, rng),
                "full_name": full_name,
                "created_at": _fmt_ts(created_dt, rng),
                "kyc_tier": kyc,
                "legacy_blocked": str(legacy_blocked),
            }
        )

    # Inject future events AFTER AS_OF_DT (2026-11-16..2026-11-19) on benign customer CUST-0001
    # specifically to demonstrate temporal leakage protection when scoring as of 2026-11-15T08:00:00Z.
    future_dev = f"DEV-{dev_seq:04d}"
    devices_rows.append(
        {
            "device_id": future_dev,
            "device_type": "mobile",
            "os_family": "android",
            "first_seen_at": _fmt_ts(AS_OF_DT + timedelta(days=2), rng),
        }
    )
    for k in range(5):
        add_login("CUST-0001", future_dev, AS_OF_DT + timedelta(days=2, minutes=k * 5), success=0)
        add_tx("CUST-0001", future_dev, AS_OF_DT + timedelta(days=2, hours=1, minutes=k * 5), "top_up", 50_000, "wallet_topup")
    add_tx("CUST-0001", future_dev, AS_OF_DT + timedelta(days=2, hours=2), "purchase", 7_500_000, "electronics")

    # Inject realistic duplicate rows across all 4 tables (must not double count)
    customers_rows.extend(customers_rows[:6])
    devices_rows.extend(devices_rows[:4])
    login_rows.extend(login_rows[:12])
    tx_rows.extend(tx_rows[:15])

    # Inject realistic malformed/invalid rows (must be QUARANTINED with reasons, never dropped silently)
    customers_rows.extend(
        [
            {"customer_id": "", "full_name": "Missing ID User", "created_at": "2026-10-01T00:00:00Z", "kyc_tier": "basic", "legacy_blocked": "0"},
            {"customer_id": "CUST-8881", "full_name": "Bad Date User", "created_at": "not-a-timestamp", "kyc_tier": "basic", "legacy_blocked": "0"},
            {"customer_id": "CUST-8882", "full_name": "", "created_at": "2026-10-05T00:00:00Z", "kyc_tier": "basic", "legacy_blocked": "0"},
        ]
    )
    devices_rows.append(
        {"device_id": "   ", "device_type": "mobile", "os_family": "android", "first_seen_at": "2026-10-01T00:00:00Z"}
    )
    login_rows.extend(
        [
            {"login_id": "LOG-99901", "customer_id": "", "device_id": "DEV-0001", "event_ts": "2026-10-10T10:00:00Z", "success": "1", "ip_country": "ID"},
            {"login_id": "LOG-99902", "customer_id": "CUST-9999", "device_id": "DEV-0001", "event_ts": "2026-10-10T10:00:00Z", "success": "1", "ip_country": "ID"},
            {"login_id": "LOG-99903", "customer_id": "CUST-0001", "device_id": "DEV-0001", "event_ts": "99/99/2026 00:00:00", "success": "1", "ip_country": "ID"},
        ]
    )
    tx_rows.extend(
        [
            {"tx_id": "TX-99901", "customer_id": "CUST-0001", "device_id": "DEV-0001", "event_ts": "2026-10-12T10:00:00Z", "tx_type": "purchase", "amount_idr": "-50000", "merchant_category": "groceries"},
            {"tx_id": "TX-99902", "customer_id": "CUST-0001", "device_id": "", "event_ts": "2026-10-12T10:00:00Z", "tx_type": "purchase", "amount_idr": "150000", "merchant_category": "groceries"},
            {"tx_id": "TX-99903", "customer_id": "CUST-9999", "device_id": "DEV-0001", "event_ts": "2026-10-12T10:00:00Z", "tx_type": "purchase", "amount_idr": "250000", "merchant_category": "groceries"},
            {"tx_id": "TX-99904", "customer_id": "CUST-0001", "device_id": "DEV-0001", "event_ts": "2026-10-12T10:00:00Z", "tx_type": "crypto_swap", "amount_idr": "250000", "merchant_category": "unknown"},
        ]
    )

    # Small scarce `reviewed_outcomes.csv` (~36 rows), POST-DATED after 2026-11-15 & biased toward legacy_blocked
    rev_seq = 1
    reviewed_candidates = [
        cid for cid, lb in legacy_by_cid.items() if lb == 1
    ][:24] + [
        cid for cid, c in cohort_by_cid.items() if c in ("fraud_ring", "ato_velocity") and legacy_by_cid[cid] == 0
    ][:12]

    for cid in reviewed_candidates:
        cohort = cohort_by_cid[cid]
        if cohort in ("fraud_ring", "ato_velocity"):
            outcome = "confirmed_fraud" if rng.random() < 0.8 else "inconclusive"
            note = "Post-period manual investigation confirmed abusive pattern." if outcome == "confirmed_fraud" else "Insufficient customer contact response."
        else:
            outcome = "confirmed_legitimate" if rng.random() < 0.85 else "inconclusive"
            note = "Verified legitimate household/personal activity." if outcome == "confirmed_legitimate" else "Customer unreachable."
        rev_dt = AS_OF_DT + timedelta(days=rng.randint(3, 12), hours=rng.randint(1, 10))
        review_rows.append(
            {
                "review_id": f"REV-{rev_seq:04d}",
                "customer_id": cid,
                "outcome": outcome,
                "reviewed_at": rev_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "reviewer_note": note,
            }
        )
        rev_seq += 1

    def write_csv(filename: str, fieldnames: list[str], rows: list[dict[str, Any]]) -> None:
        with (raw_dir / filename).open("w", encoding="utf-8", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(rows)

    write_csv("customers.csv", ["customer_id", "full_name", "created_at", "kyc_tier", "legacy_blocked"], customers_rows)
    write_csv("devices.csv", ["device_id", "device_type", "os_family", "first_seen_at"], devices_rows)
    write_csv("login_events.csv", ["login_id", "customer_id", "device_id", "event_ts", "success", "ip_country"], login_rows)
    write_csv("transactions.csv", ["tx_id", "customer_id", "device_id", "event_ts", "tx_type", "amount_idr", "merchant_category"], tx_rows)
    write_csv("reviewed_outcomes.csv", ["review_id", "customer_id", "outcome", "reviewed_at", "reviewer_note"], review_rows)

    return {
        "raw_customers": len(customers_rows),
        "raw_devices": len(devices_rows),
        "raw_login_events": len(login_rows),
        "raw_transactions": len(tx_rows),
        "raw_reviewed_outcomes": len(review_rows),
    }


def seed_database(db_path: str | None = None, reset: bool = True) -> dict[str, Any]:
    path = db_path or get_db_path()
    raw_dir = pathlib.Path(__file__).resolve().parent / "data" / "raw"
    raw_counts = generate_raw_csvs(raw_dir)

    db_file = pathlib.Path(path)
    if reset and db_file.exists():
        db_file.unlink()

    conn = get_connection(path)
    init_db(conn)
    ingest_summary = ingest_raw_directory(conn, raw_dir, db_path=path)
    conn.close()

    return {
        "seed": SEED,
        "raw_counts": raw_counts,
        "ingest_summary": ingest_summary.model_dump(),
    }


if __name__ == "__main__":
    result = seed_database(reset=True)
    print(json.dumps(result, indent=2))
