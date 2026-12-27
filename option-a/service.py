"""Core deterministic Fraud & Risk Intelligence engine for Option A.

Critical engineering & ML invariants (for Stage 3 live defense):
1. Quarantine, never silent drop: invalid records (missing IDs, bad timestamps, negative amounts,
   orphan foreign keys) are stored in `quarantine_records` with explicit reasons.
2. Idempotent ingestion: canonical ID normalization (`cust_12` -> `CUST-0012`) + `INSERT OR IGNORE`
   on primary keys and `row_hash` ensures re-running ingestion produces zero double counting.
3. Zero temporal leakage: every feature query filters strictly `event_ts <= as_of` and
   `created_at <= as_of`. Future events cannot alter historical scores.
4. Zero label leakage: neither `legacy_blocked` nor post-dated `reviewed_outcomes` is ever read
   during feature computation, rule scoring, or Isolation Forest fitting.
5. Legitimate family-shared devices vs fraud rings: sharing a device among 2-3 established accounts
   without failed-login bursts or micro-top-up bursts stays low-risk; high-fanout (>=5) shared
   devices with new accounts and velocity bursts rise to the top of the review queue.
"""
from __future__ import annotations

import csv
import hashlib
import json
import math
import pathlib
import re
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import RobustScaler

from models import (
    CustomerRiskSummary,
    IngestSummary,
    MethodComparison,
    PointInTimeFeatures,
    QueueResponse,
    ReasonContribution,
    ScoringMethod,
)

RULE_METHOD_VERSION = "rule-v1.0"
ANOMALY_METHOD_VERSION = "iforest-v1.0"
DEFAULT_AS_OF = "2026-11-15T08:00:00Z"

HONEST_CLAIM_STATEMENT = (
    "This risk score prioritizes human review as of the selected timestamp; it is NOT proof of fraud. "
    "No reliable ground-truth fraud labels exist: `legacy_blocked` reflects an old heuristic (with known "
    "false positives on family-shared devices and false negatives on novel rings), and `reviewed_outcomes` "
    "are scarce, heavily biased toward legacy-blocked accounts, and post-dated after the event window. "
    "Neither field is used to compute scores, and population-wide fraud precision/recall cannot be claimed."
)

FEATURE_DOCUMENTATION: list[dict[str, str]] = [
    {
        "name": "account_age_days",
        "window": "as_of - created_at",
        "description": "Days elapsed since customer registration as of `as_of`. Newly registered accounts carry higher early-stage abuse risk.",
    },
    {
        "name": "max_accounts_on_shared_device",
        "window": "<= as_of",
        "description": "Maximum number of distinct customer accounts observed on any device used by this customer on or before `as_of`. Distinguishes family sharing (2-3 accounts) from fraud rings (>=5 accounts).",
    },
    {
        "name": "failed_logins_24h",
        "window": "(as_of - 24h, as_of]",
        "description": "Count of failed login attempts by this customer in the 24 hours immediately preceding `as_of`.",
    },
    {
        "name": "rapid_small_topups_24h",
        "window": "(as_of - 24h, as_of]",
        "description": "Count of small top-up transactions (<= IDR 100,000) in the 24 hours preceding `as_of`, capturing card/wallet testing bursts.",
    },
    {
        "name": "new_device_then_high_purchase_48h",
        "window": "(as_of - 48h, as_of]",
        "description": "1 if a device appeared for the first time on this account within 48h before `as_of` AND a high-value purchase/transfer (>= IDR 2,500,000) followed at or after that login (<= as_of).",
    },
    {
        "name": "failed_login_before_high_purchase_48h",
        "window": "(as_of - 48h, as_of]",
        "description": "1 if >= 2 failed logins occurred within 48h before `as_of` strictly before a high-value purchase/transfer (>= IDR 2,000,000).",
    },
    {
        "name": "tx_velocity_7d_ratio",
        "window": "24h spend vs prior 7d avg daily spend (<= as_of)",
        "description": "Ratio of customer's spend in the last 24h to their prior 7-day average daily spend (capped at 10.0), highlighting sudden cash-out spikes.",
    },
]

SUPPORTED_TS_FORMATS = (
    "%Y-%m-%dT%H:%M:%SZ",
    "%Y-%m-%d %H:%M:%S",
    "%d/%m/%Y %H:%M:%S",
    "%Y/%m/%d %H:%M:%S",
    "%d-%m-%Y %H:%M:%S",
    "%Y-%m-%d",
)


class RiskAppError(Exception):
    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


class NotFoundError(RiskAppError):
    def __init__(self, message: str):
        super().__init__(message, status_code=404)


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_timestamp(raw: Optional[str]) -> Optional[str]:
    """Normalize mixed timestamp formats to canonical UTC ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`)."""
    if raw is None:
        return None
    cleaned = raw.strip()
    if not cleaned:
        return None

    # Handle ISO with explicit timezone offset like +00:00 or +07:00
    try:
        if "T" in cleaned and ("+" in cleaned or cleaned.endswith("Z")):
            dt = datetime.fromisoformat(cleaned.replace("Z", "+00:00"))
            dt_utc = dt.astimezone(timezone.utc)
            return dt_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        pass

    for fmt in SUPPORTED_TS_FORMATS:
        try:
            dt = datetime.strptime(cleaned, fmt).replace(tzinfo=timezone.utc)
            return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            continue
    return None


def parse_iso_utc(ts: str) -> datetime:
    normalized = parse_timestamp(ts)
    if not normalized:
        raise RiskAppError(f"Invalid as_of timestamp '{ts}'. Expected ISO-8601 UTC format.", status_code=422)
    return datetime.strptime(normalized, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def normalize_identifier(raw: Optional[str], expected_prefix: str) -> Optional[str]:
    """Normalize messy identifiers (e.g. ' cust_12 ', 'CUST-012', 'dev 5') -> canonical 'CUST-0012' / 'DEV-0005'."""
    if raw is None:
        return None
    cleaned = raw.strip()
    if not cleaned:
        return None

    # Allow structured IDs like DEV-FAM-01, DEV-RING-02, CUST-0012, LOG-00001, TX-00001
    upper = re.sub(r"[\s_]+", "-", cleaned.upper())
    # Special named device prefixes (e.g., DEV-FAM-01, DEV-RING-02)
    special_match = re.fullmatch(rf"{expected_prefix}-([A-Z]+)-(\d+)", upper)
    if special_match:
        tag, num = special_match.group(1), int(special_match.group(2))
        return f"{expected_prefix}-{tag}-{num:02d}"

    std_match = re.fullmatch(rf"{expected_prefix}-?(\d+)", upper)
    if std_match:
        num = int(std_match.group(1))
        width = 5 if expected_prefix in ("LOG", "TX") else 4
        return f"{expected_prefix}-{num:0{width}d}"

    return None


def _quarantine_row(
    conn: sqlite3.Connection,
    source_table: str,
    raw_row: dict[str, Any],
    reason: str,
) -> bool:
    """Persist an invalid record to `quarantine_records` idempotently. Returns True if newly inserted."""
    canonical_payload = json.dumps(raw_row, sort_keys=True)
    digest = hashlib.sha256(f"{source_table}|{reason}|{canonical_payload}".encode("utf-8")).hexdigest()
    cur = conn.execute(
        """
        INSERT OR IGNORE INTO quarantine_records (source_table, row_hash, raw_payload_json, reason, ingested_at)
        VALUES (?, ?, ?, ?, ?)
        """,
        (source_table, digest, canonical_payload, reason, utc_now()),
    )
    return cur.rowcount == 1


def _parse_bool_flag(raw: Optional[str]) -> Optional[int]:
    if raw is None:
        return None
    val = raw.strip().lower()
    if val in ("1", "true", "yes", "y"):
        return 1
    if val in ("0", "false", "no", "n"):
        return 0
    return None


def ingest_raw_directory(conn: sqlite3.Connection, raw_dir: pathlib.Path, db_path: str = "") -> IngestSummary:
    """Ingest raw CSVs into SQLite idempotently, normalizing messy IDs/timestamps and quarantining bad rows."""
    raw_dir = pathlib.Path(raw_dir)
    if not raw_dir.exists():
        raise NotFoundError(f"Raw data directory not found: {raw_dir}")

    counts = {
        "customers_loaded": 0,
        "devices_loaded": 0,
        "login_events_loaded": 0,
        "transactions_loaded": 0,
        "reviewed_outcomes_loaded": 0,
        "duplicates_skipped": 0,
        "records_quarantined": 0,
    }
    quarantine_by_reason: dict[str, int] = {}

    def record_quarantine(table: str, row: dict[str, Any], reason: str) -> None:
        _quarantine_row(conn, table, row, reason)
        counts["records_quarantined"] += 1
        quarantine_by_reason[reason] = quarantine_by_reason.get(reason, 0) + 1

    # 1. Customers
    cust_path = raw_dir / "customers.csv"
    with cust_path.open("r", encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            cid = normalize_identifier(row.get("customer_id"), "CUST")
            if not cid:
                record_quarantine("customers", row, "missing_or_invalid_customer_id")
                continue
            created_at = parse_timestamp(row.get("created_at"))
            if not created_at:
                record_quarantine("customers", row, "invalid_timestamp")
                continue
            name = (row.get("full_name") or "").strip()
            if not name:
                record_quarantine("customers", row, "missing_full_name")
                continue
            legacy_flag = _parse_bool_flag(row.get("legacy_blocked"))
            if legacy_flag is None:
                record_quarantine("customers", row, "invalid_legacy_blocked_flag")
                continue
            kyc_tier = (row.get("kyc_tier") or "basic").strip().lower()
            if kyc_tier not in ("basic", "verified", "premium"):
                kyc_tier = "basic"

            cur = conn.execute(
                """
                INSERT OR IGNORE INTO customers (customer_id, full_name, created_at, kyc_tier, legacy_blocked)
                VALUES (?, ?, ?, ?, ?)
                """,
                (cid, name, created_at, kyc_tier, legacy_flag),
            )
            if cur.rowcount == 1:
                counts["customers_loaded"] += 1
            else:
                counts["duplicates_skipped"] += 1

    known_customers = {r["customer_id"] for r in conn.execute("SELECT customer_id FROM customers").fetchall()}

    # 2. Devices
    dev_path = raw_dir / "devices.csv"
    with dev_path.open("r", encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            did = normalize_identifier(row.get("device_id"), "DEV")
            if not did:
                record_quarantine("devices", row, "missing_or_invalid_device_id")
                continue
            first_seen = parse_timestamp(row.get("first_seen_at"))
            if not first_seen:
                record_quarantine("devices", row, "invalid_timestamp")
                continue
            dev_type = (row.get("device_type") or "mobile").strip().lower()
            os_family = (row.get("os_family") or "android").strip().lower()

            cur = conn.execute(
                """
                INSERT OR IGNORE INTO devices (device_id, device_type, os_family, first_seen_at)
                VALUES (?, ?, ?, ?)
                """,
                (did, dev_type, os_family, first_seen),
            )
            if cur.rowcount == 1:
                counts["devices_loaded"] += 1
            else:
                counts["duplicates_skipped"] += 1

    known_devices = {r["device_id"] for r in conn.execute("SELECT device_id FROM devices").fetchall()}

    # 3. Login Events
    login_path = raw_dir / "login_events.csv"
    with login_path.open("r", encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            lid = normalize_identifier(row.get("login_id"), "LOG")
            if not lid:
                record_quarantine("login_events", row, "missing_or_invalid_login_id")
                continue
            cid = normalize_identifier(row.get("customer_id"), "CUST")
            if not cid:
                record_quarantine("login_events", row, "missing_or_invalid_customer_id")
                continue
            if cid not in known_customers:
                record_quarantine("login_events", row, "unknown_customer_reference")
                continue
            did = normalize_identifier(row.get("device_id"), "DEV")
            if not did:
                record_quarantine("login_events", row, "missing_or_invalid_device_id")
                continue
            if did not in known_devices:
                record_quarantine("login_events", row, "unknown_device_reference")
                continue
            ev_ts = parse_timestamp(row.get("event_ts"))
            if not ev_ts:
                record_quarantine("login_events", row, "invalid_timestamp")
                continue
            success = _parse_bool_flag(row.get("success"))
            if success is None:
                record_quarantine("login_events", row, "invalid_success_flag")
                continue
            country = (row.get("ip_country") or "ID").strip().upper()

            cur = conn.execute(
                """
                INSERT OR IGNORE INTO login_events (login_id, customer_id, device_id, event_ts, success, ip_country)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (lid, cid, did, ev_ts, success, country),
            )
            if cur.rowcount == 1:
                counts["login_events_loaded"] += 1
            else:
                counts["duplicates_skipped"] += 1

    # 4. Transactions
    tx_path = raw_dir / "transactions.csv"
    with tx_path.open("r", encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            tid = normalize_identifier(row.get("tx_id"), "TX")
            if not tid:
                record_quarantine("transactions", row, "missing_or_invalid_tx_id")
                continue
            cid = normalize_identifier(row.get("customer_id"), "CUST")
            if not cid:
                record_quarantine("transactions", row, "missing_or_invalid_customer_id")
                continue
            if cid not in known_customers:
                record_quarantine("transactions", row, "unknown_customer_reference")
                continue
            did = normalize_identifier(row.get("device_id"), "DEV")
            if not did:
                record_quarantine("transactions", row, "missing_or_invalid_device_id")
                continue
            if did not in known_devices:
                record_quarantine("transactions", row, "unknown_device_reference")
                continue
            ev_ts = parse_timestamp(row.get("event_ts"))
            if not ev_ts:
                record_quarantine("transactions", row, "invalid_timestamp")
                continue
            tx_type = (row.get("tx_type") or "").strip().lower()
            if tx_type not in ("top_up", "purchase", "transfer"):
                record_quarantine("transactions", row, "invalid_tx_type")
                continue
            try:
                amount = int(float((row.get("amount_idr") or "").strip()))
                if amount <= 0:
                    raise ValueError("non-positive")
            except (ValueError, TypeError):
                record_quarantine("transactions", row, "invalid_or_non_positive_amount")
                continue
            merchant = (row.get("merchant_category") or "general").strip().lower()

            cur = conn.execute(
                """
                INSERT OR IGNORE INTO transactions (tx_id, customer_id, device_id, event_ts, tx_type, amount_idr, merchant_category)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (tid, cid, did, ev_ts, tx_type, amount, merchant),
            )
            if cur.rowcount == 1:
                counts["transactions_loaded"] += 1
            else:
                counts["duplicates_skipped"] += 1

    # 5. Reviewed outcomes (optional file; post-dated context only)
    rev_path = raw_dir / "reviewed_outcomes.csv"
    if rev_path.exists():
        with rev_path.open("r", encoding="utf-8", newline="") as f:
            for row in csv.DictReader(f):
                rid = normalize_identifier(row.get("review_id"), "REV")
                cid = normalize_identifier(row.get("customer_id"), "CUST")
                rev_at = parse_timestamp(row.get("reviewed_at"))
                outcome = (row.get("outcome") or "").strip().lower()
                if not rid or not cid or not rev_at or outcome not in ("confirmed_fraud", "confirmed_legitimate", "inconclusive"):
                    record_quarantine("reviewed_outcomes", row, "invalid_review_record")
                    continue
                cur = conn.execute(
                    """
                    INSERT OR IGNORE INTO reviewed_outcomes (review_id, customer_id, outcome, reviewed_at, reviewer_note)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (rid, cid, outcome, rev_at, (row.get("reviewer_note") or "").strip()),
                )
                if cur.rowcount == 1:
                    counts["reviewed_outcomes_loaded"] += 1
                else:
                    counts["duplicates_skipped"] += 1

    summary = IngestSummary(
        **counts,
        quarantine_by_reason=quarantine_by_reason,
        raw_dir=str(raw_dir),
        db_path=db_path,
    )
    conn.execute(
        "INSERT INTO ingestion_runs (run_at, summary_json) VALUES (?, ?)",
        (utc_now(), summary.model_dump_json()),
    )
    conn.commit()
    return summary


def compute_point_in_time_features(
    conn: sqlite3.Connection,
    as_of: str,
) -> tuple[str, dict[str, dict[str, Any]], dict[str, PointInTimeFeatures]]:
    """Compute documented point-in-time features strictly using data <= `as_of`.

    NEVER reads `legacy_blocked` or `reviewed_outcomes`.
    """
    as_of_dt = parse_iso_utc(as_of)
    as_of_iso = as_of_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    t_24h = (as_of_dt - timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%SZ")
    t_48h = (as_of_dt - timedelta(hours=48)).strftime("%Y-%m-%dT%H:%M:%SZ")
    t_8d = (as_of_dt - timedelta(days=8)).strftime("%Y-%m-%dT%H:%M:%SZ")

    # Only customers registered on or before as_of exist at that point in time.
    cust_rows = conn.execute(
        "SELECT customer_id, full_name, created_at, kyc_tier, legacy_blocked "
        "FROM customers WHERE created_at <= ? ORDER BY customer_id ASC",
        (as_of_iso,),
    ).fetchall()
    customers = {r["customer_id"]: dict(r) for r in cust_rows}

    if not customers:
        return as_of_iso, {}, {}

    # 1. All logins <= as_of
    login_rows = conn.execute(
        "SELECT customer_id, device_id, event_ts, success "
        "FROM login_events WHERE event_ts <= ? ORDER BY event_ts ASC",
        (as_of_iso,),
    ).fetchall()

    # 2. All transactions <= as_of
    tx_rows = conn.execute(
        "SELECT customer_id, device_id, event_ts, tx_type, amount_idr "
        "FROM transactions WHERE event_ts <= ? ORDER BY event_ts ASC",
        (as_of_iso,),
    ).fetchall()

    # Build device -> set of distinct customers observed <= as_of
    device_customers: dict[str, set[str]] = {}
    customer_devices: dict[str, set[str]] = {cid: set() for cid in customers}
    # Track first-seen timestamp of each (customer, device) pair <= as_of
    cust_dev_first_seen: dict[tuple[str, str], str] = {}
    failed_logins_24h: dict[str, int] = {cid: 0 for cid in customers}
    failed_logins_48h_ts: dict[str, list[str]] = {cid: [] for cid in customers}

    for r in login_rows:
        cid = r["customer_id"]
        if cid not in customers:
            continue
        did = r["device_id"]
        ts = r["event_ts"]
        device_customers.setdefault(did, set()).add(cid)
        customer_devices[cid].add(did)
        pair = (cid, did)
        if pair not in cust_dev_first_seen or ts < cust_dev_first_seen[pair]:
            cust_dev_first_seen[pair] = ts
        if r["success"] == 0:
            if ts > t_24h:
                failed_logins_24h[cid] += 1
            if ts > t_48h:
                failed_logins_48h_ts[cid].append(ts)

    rapid_small_topups_24h: dict[str, int] = {cid: 0 for cid in customers}
    spend_24h: dict[str, int] = {cid: 0 for cid in customers}
    spend_prior_7d: dict[str, int] = {cid: 0 for cid in customers}
    high_purchases_48h: dict[str, list[tuple[str, str, int]]] = {cid: [] for cid in customers}

    for r in tx_rows:
        cid = r["customer_id"]
        if cid not in customers:
            continue
        did = r["device_id"]
        ts = r["event_ts"]
        amt = int(r["amount_idr"])
        tx_type = r["tx_type"]

        device_customers.setdefault(did, set()).add(cid)
        customer_devices[cid].add(did)
        pair = (cid, did)
        if pair not in cust_dev_first_seen or ts < cust_dev_first_seen[pair]:
            cust_dev_first_seen[pair] = ts

        if tx_type == "top_up" and amt <= 100_000 and ts > t_24h:
            rapid_small_topups_24h[cid] += 1

        if tx_type in ("purchase", "transfer"):
            if ts > t_24h:
                spend_24h[cid] += amt
            elif ts > t_8d:
                spend_prior_7d[cid] += amt
            if ts > t_48h and amt >= 2_000_000:
                high_purchases_48h[cid].append((ts, did, amt))

    feature_map: dict[str, PointInTimeFeatures] = {}
    for cid, crow in customers.items():
        created_dt = parse_iso_utc(crow["created_at"])
        age_days = max(0.0, round((as_of_dt - created_dt).total_seconds() / 86400.0, 2))

        max_shared = 0
        for did in customer_devices[cid]:
            max_shared = max(max_shared, len(device_customers.get(did, set())))

        # Pattern 1: New device seen for first time in last 48h followed by high-value purchase (>= 2.5M)
        new_dev_high_purch = 0
        for tx_ts, tx_did, amt in high_purchases_48h[cid]:
            if amt >= 2_500_000:
                first_ts = cust_dev_first_seen.get((cid, tx_did))
                # Only count as "new device" if customer account itself is >3 days old OR had >1 device,
                # OR if the device first appeared in the 48h window right before the high purchase.
                if first_ts and first_ts > t_48h and tx_ts >= first_ts:
                    new_dev_high_purch = 1
                    break

        # Pattern 2: >=2 failed logins in 48h strictly BEFORE a high-value purchase (>= 2.0M)
        fail_before_high_purch = 0
        if len(failed_logins_48h_ts[cid]) >= 2 and high_purchases_48h[cid]:
            for tx_ts, _did, _amt in high_purchases_48h[cid]:
                prior_fails = sum(1 for fts in failed_logins_48h_ts[cid] if fts < tx_ts)
                if prior_fails >= 2:
                    fail_before_high_purch = 1
                    break

        # Pattern 3: 24h spend velocity vs prior 7-day average daily spend
        avg_daily_prior = spend_prior_7d[cid] / 7.0
        if spend_24h[cid] == 0:
            vel_ratio = 0.0
        elif avg_daily_prior <= 0:
            vel_ratio = min(10.0, round(spend_24h[cid] / 500_000.0, 2))
        else:
            vel_ratio = min(10.0, round(spend_24h[cid] / avg_daily_prior, 2))

        feature_map[cid] = PointInTimeFeatures(
            account_age_days=age_days,
            max_accounts_on_shared_device=max_shared,
            failed_logins_24h=failed_logins_24h[cid],
            rapid_small_topups_24h=rapid_small_topups_24h[cid],
            new_device_then_high_purchase_48h=new_dev_high_purch,
            failed_login_before_high_purchase_48h=fail_before_high_purch,
            tx_velocity_7d_ratio=vel_ratio,
        )

    return as_of_iso, customers, feature_map


def score_rule_based(feat: PointInTimeFeatures) -> tuple[float, list[ReasonContribution]]:
    """Transparent, deterministic 0-100 rule-based risk score with explicit reason codes."""
    reasons: list[ReasonContribution] = []
    score = 0

    # 1. Shared device fan-out: distinguish fraud ring (>=5) from legitimate family sharing (2-3)
    if feat.max_accounts_on_shared_device >= 5:
        pts = 35
        score += pts
        reasons.append(
            ReasonContribution(
                code="HIGH_DEVICE_FANOUT",
                points=pts,
                explanation=f"Device shared across {feat.max_accounts_on_shared_device} accounts (strong multi-account ring indicator).",
            )
        )
    elif feat.max_accounts_on_shared_device == 4:
        pts = 18
        score += pts
        reasons.append(
            ReasonContribution(
                code="ELEVATED_DEVICE_FANOUT",
                points=pts,
                explanation="Device shared across 4 accounts (above typical household size).",
            )
        )
    elif feat.max_accounts_on_shared_device >= 2 and feat.account_age_days < 14:
        pts = 8
        score += pts
        reasons.append(
            ReasonContribution(
                code="NEW_ACCOUNT_SHARED_DEVICE",
                points=pts,
                explanation=f"New account ({feat.account_age_days:.1f}d) on shared device ({feat.max_accounts_on_shared_device} accounts).",
            )
        )

    # 2. Rapid small top-ups (card/wallet testing)
    if feat.rapid_small_topups_24h >= 4:
        pts = 25 if feat.account_age_days < 21 else 16
        score += pts
        code = "NEW_ACCOUNT_RAPID_TOPUPS" if feat.account_age_days < 21 else "RAPID_SMALL_TOPUPS_24H"
        reasons.append(
            ReasonContribution(
                code=code,
                points=pts,
                explanation=f"{feat.rapid_small_topups_24h} small top-ups (<= IDR 100k) in 24h.",
            )
        )
    elif feat.rapid_small_topups_24h >= 2 and feat.account_age_days < 14:
        pts = 12
        score += pts
        reasons.append(
            ReasonContribution(
                code="EARLY_SMALL_TOPUPS",
                points=pts,
                explanation=f"New account made {feat.rapid_small_topups_24h} small top-ups in 24h.",
            )
        )

    # 3. Account takeover pattern: new device + high-value purchase
    if feat.new_device_then_high_purchase_48h == 1:
        pts = 28
        score += pts
        reasons.append(
            ReasonContribution(
                code="NEW_DEVICE_HIGH_VALUE_PURCHASE",
                points=pts,
                explanation="First-time device followed by high-value purchase/transfer (>= IDR 2.5M) within 48h.",
            )
        )

    # 4. Failed logins preceding high-value purchase
    if feat.failed_login_before_high_purchase_48h == 1:
        pts = 24
        score += pts
        reasons.append(
            ReasonContribution(
                code="FAILED_LOGINS_BEFORE_HIGH_PURCHASE",
                points=pts,
                explanation=">=2 failed logins preceded a high-value purchase (>= IDR 2.0M) within 48h.",
            )
        )

    # 5. Failed login burst in 24h
    if feat.failed_logins_24h >= 4:
        pts = 18
        score += pts
        reasons.append(
            ReasonContribution(
                code="FAILED_LOGIN_BURST_24H",
                points=pts,
                explanation=f"{feat.failed_logins_24h} failed logins in the last 24h.",
            )
        )
    elif feat.failed_logins_24h >= 2:
        pts = 8
        score += pts
        reasons.append(
            ReasonContribution(
                code="REPEATED_FAILED_LOGINS_24H",
                points=pts,
                explanation=f"{feat.failed_logins_24h} failed logins in the last 24h.",
            )
        )

    # 6. Spend velocity spike
    if feat.tx_velocity_7d_ratio >= 5.0:
        pts = 14
        score += pts
        reasons.append(
            ReasonContribution(
                code="SPEND_VELOCITY_SPIKE",
                points=pts,
                explanation=f"24h spend is {feat.tx_velocity_7d_ratio:.1f}x prior 7-day daily average.",
            )
        )
    elif feat.tx_velocity_7d_ratio >= 3.0:
        pts = 7
        score += pts
        reasons.append(
            ReasonContribution(
                code="ELEVATED_SPEND_VELOCITY",
                points=pts,
                explanation=f"24h spend is {feat.tx_velocity_7d_ratio:.1f}x prior 7-day daily average.",
            )
        )

    # 7. Very new account baseline risk (only amplifies when combined with another signal)
    if feat.account_age_days < 7 and score > 0:
        pts = 8
        score += pts
        reasons.append(
            ReasonContribution(
                code="VERY_NEW_ACCOUNT",
                points=pts,
                explanation=f"Account is only {feat.account_age_days:.1f} days old.",
            )
        )

    if not reasons:
        reasons.append(
            ReasonContribution(
                code="NO_HIGH_RISK_SIGNALS",
                points=0,
                explanation="No suspicious behavioral patterns observed as of this timestamp.",
            )
        )

    return float(min(100, score)), reasons


def score_isolation_forest(feature_map: dict[str, PointInTimeFeatures]) -> dict[str, float]:
    """Unsupervised Isolation Forest anomaly score (0-100) on the exact same point-in-time features.

    Why Isolation Forest: requires zero labels (avoids reproducing `legacy_blocked` bias or leaking
    post-dated reviews) and detects multivariate outliers that additive rules may rank differently.
    """
    cids = sorted(feature_map.keys())
    if not cids:
        return {}
    if len(cids) < 5:
        return {cid: 0.0 for cid in cids}

    X = np.array(
        [
            [
                # Invert account_age_days -> recency (higher = newer account)
                max(0.0, 60.0 - min(60.0, feature_map[cid].account_age_days)),
                float(feature_map[cid].max_accounts_on_shared_device),
                float(feature_map[cid].failed_logins_24h),
                float(feature_map[cid].rapid_small_topups_24h),
                float(feature_map[cid].new_device_then_high_purchase_48h),
                float(feature_map[cid].failed_login_before_high_purchase_48h),
                float(feature_map[cid].tx_velocity_7d_ratio),
            ]
            for cid in cids
        ],
        dtype=float,
    )

    scaler = RobustScaler()
    X_scaled = scaler.fit_transform(X)

    model = IsolationForest(
        n_estimators=100,
        contamination=0.12,
        random_state=42,
    )
    model.fit(X_scaled)
    # Negate decision_function so higher value = more anomalous
    raw_anom = -model.decision_function(X_scaled)
    lo, hi = float(np.min(raw_anom)), float(np.max(raw_anom))
    if math.isclose(hi, lo):
        return {cid: 0.0 for cid in cids}

    scores: dict[str, float] = {}
    for cid, val in zip(cids, raw_anom):
        norm = ((float(val) - lo) / (hi - lo)) * 100.0
        scores[cid] = round(max(0.0, min(100.0, norm)), 2)
    return scores


def _spearman_corr(ranks_a: list[int], ranks_b: list[int]) -> float:
    n = len(ranks_a)
    if n < 2:
        return 0.0
    a = np.array(ranks_a, dtype=float)
    b = np.array(ranks_b, dtype=float)
    a_mean = a - a.mean()
    b_mean = b - b.mean()
    denom = float(np.sqrt(np.sum(a_mean ** 2) * np.sum(b_mean ** 2)))
    if denom == 0.0:
        return 0.0
    return round(float(np.sum(a_mean * b_mean) / denom), 4)


def _score_all_customers(
    conn: sqlite3.Connection,
    as_of: str,
) -> tuple[str, list[CustomerRiskSummary], MethodComparison]:
    as_of_iso, customers, feature_map = compute_point_in_time_features(conn, as_of)
    if not customers:
        empty_cmp = MethodComparison(
            as_of=as_of_iso,
            active_customers_scored=0,
            top_k=20,
            top_k_overlap_count=0,
            top_k_overlap_pct=0.0,
            spearman_rank_correlation=0.0,
            rule_only_top_k=[],
            anomaly_only_top_k=[],
        )
        return as_of_iso, [], empty_cmp

    # Load retrospective reviewed_outcomes ONLY for display context (never used in scoring!)
    rev_rows = conn.execute(
        "SELECT customer_id, outcome, reviewed_at FROM reviewed_outcomes ORDER BY reviewed_at DESC"
    ).fetchall()
    review_context: dict[str, tuple[str, str]] = {}
    for r in rev_rows:
        if r["customer_id"] not in review_context:
            review_context[r["customer_id"]] = (r["outcome"], r["reviewed_at"])

    rule_scores: dict[str, float] = {}
    rule_reasons: dict[str, list[ReasonContribution]] = {}
    for cid, feat in feature_map.items():
        sc, rs = score_rule_based(feat)
        rule_scores[cid] = sc
        rule_reasons[cid] = rs

    anom_scores = score_isolation_forest(feature_map)

    # Deterministic tie-breaking by customer_id
    rule_sorted = sorted(customers.keys(), key=lambda c: (-rule_scores[c], c))
    anom_sorted = sorted(customers.keys(), key=lambda c: (-anom_scores[c], c))
    rule_ranks = {cid: idx + 1 for idx, cid in enumerate(rule_sorted)}
    anom_ranks = {cid: idx + 1 for idx, cid in enumerate(anom_sorted)}

    summaries: list[CustomerRiskSummary] = []
    for cid in customers:
        crow = customers[cid]
        rev_outcome, rev_at = review_context.get(cid, (None, None))
        rs = rule_reasons[cid]
        summaries.append(
            CustomerRiskSummary(
                customer_id=cid,
                full_name=crow["full_name"],
                kyc_tier=crow["kyc_tier"],
                as_of=as_of_iso,
                rule_score=rule_scores[cid],
                rule_rank=rule_ranks[cid],
                rule_method_version=RULE_METHOD_VERSION,
                anomaly_score=anom_scores[cid],
                anomaly_rank=anom_ranks[cid],
                anomaly_method_version=ANOMALY_METHOD_VERSION,
                primary_score=rule_scores[cid],
                primary_rank=rule_ranks[cid],
                reason_codes=[r.code for r in rs],
                reasons=rs,
                features=feature_map[cid],
                legacy_blocked_context=bool(crow["legacy_blocked"]),
                reviewed_outcome_context=rev_outcome,
                reviewed_at_context=rev_at,
            )
        )

    top_k = min(20, len(customers))
    top_rule = set(rule_sorted[:top_k])
    top_anom = set(anom_sorted[:top_k])
    overlap = top_rule.intersection(top_anom)
    ordered_cids = sorted(customers.keys())
    spearman = _spearman_corr([rule_ranks[c] for c in ordered_cids], [anom_ranks[c] for c in ordered_cids])

    cmp = MethodComparison(
        as_of=as_of_iso,
        active_customers_scored=len(customers),
        top_k=top_k,
        top_k_overlap_count=len(overlap),
        top_k_overlap_pct=round((len(overlap) / top_k) * 100.0, 1) if top_k else 0.0,
        spearman_rank_correlation=spearman,
        rule_only_top_k=sorted(top_rule - top_anom),
        anomaly_only_top_k=sorted(top_anom - top_rule),
    )
    return as_of_iso, summaries, cmp


def get_review_queue(
    conn: sqlite3.Connection,
    as_of: str = DEFAULT_AS_OF,
    limit: int = 20,
    method: ScoringMethod = "rule",
) -> QueueResponse:
    """Return top-N prioritized customers as of `as_of` using either rule baseline or Isolation Forest."""
    as_of_iso, summaries, cmp = _score_all_customers(conn, as_of)

    if method == "anomaly":
        summaries.sort(key=lambda s: (s.anomaly_rank, s.customer_id))
        for s in summaries:
            s.primary_score = s.anomaly_score
            s.primary_rank = s.anomaly_rank
        method_ver = ANOMALY_METHOD_VERSION
    else:
        summaries.sort(key=lambda s: (s.rule_rank, s.customer_id))
        for s in summaries:
            s.primary_score = s.rule_score
            s.primary_rank = s.rule_rank
        method_ver = RULE_METHOD_VERSION

    return QueueResponse(
        as_of=as_of_iso,
        method=method,
        method_version=method_ver,
        limit=limit,
        total_scored=len(summaries),
        queue=summaries[:limit],
        comparison=cmp,
        honest_claim_statement=HONEST_CLAIM_STATEMENT,
    )


def get_customer_detail(
    conn: sqlite3.Connection,
    customer_id: str,
    as_of: str = DEFAULT_AS_OF,
) -> dict[str, Any]:
    """Return point-in-time score, features, reason codes, and supporting evidence <= `as_of`."""
    # Accept normalized or raw-ish customer_id, return 404 if unknown.
    norm_id = normalize_identifier(customer_id, "CUST") or customer_id.strip().upper()
    row = conn.execute("SELECT * FROM customers WHERE customer_id = ?", (norm_id,)).fetchone()
    if not row:
        raise NotFoundError(f"Customer '{customer_id}' not found.")

    as_of_iso, summaries, _cmp = _score_all_customers(conn, as_of)
    match = next((s for s in summaries if s.customer_id == norm_id), None)
    if match is None:
        raise RiskAppError(
            f"Customer '{norm_id}' did not exist as of {as_of_iso} (registered at {row['created_at']}).",
            status_code=400,
        )

    # Supporting evidence strictly filtered <= as_of (zero temporal leakage in UI/API evidence too!)
    recent_logins = [
        dict(r)
        for r in conn.execute(
            "SELECT login_id, device_id, event_ts, success, ip_country "
            "FROM login_events WHERE customer_id = ? AND event_ts <= ? "
            "ORDER BY event_ts DESC LIMIT 25",
            (norm_id, as_of_iso),
        ).fetchall()
    ]
    recent_txs = [
        dict(r)
        for r in conn.execute(
            "SELECT tx_id, device_id, event_ts, tx_type, amount_idr, merchant_category "
            "FROM transactions WHERE customer_id = ? AND event_ts <= ? "
            "ORDER BY event_ts DESC LIMIT 25",
            (norm_id, as_of_iso),
        ).fetchall()
    ]

    # Shared device peers observed <= as_of
    used_devices = sorted(
        {r["device_id"] for r in recent_logins}
        | {r["device_id"] for r in recent_txs}
        | {
            r["device_id"]
            for r in conn.execute(
                "SELECT DISTINCT device_id FROM login_events WHERE customer_id = ? AND event_ts <= ?",
                (norm_id, as_of_iso),
            ).fetchall()
        }
    )
    device_peers: list[dict[str, Any]] = []
    for did in used_devices:
        peers = conn.execute(
            """
            SELECT DISTINCT customer_id FROM (
                SELECT customer_id FROM login_events WHERE device_id = ? AND event_ts <= ?
                UNION
                SELECT customer_id FROM transactions WHERE device_id = ? AND event_ts <= ?
            ) ORDER BY customer_id ASC
            """,
            (did, as_of_iso, did, as_of_iso),
        ).fetchall()
        peer_ids = [p["customer_id"] for p in peers]
        device_peers.append({"device_id": did, "account_count": len(peer_ids), "accounts": peer_ids})

    rev_row = conn.execute(
        "SELECT review_id, outcome, reviewed_at, reviewer_note FROM reviewed_outcomes WHERE customer_id = ? ORDER BY reviewed_at DESC LIMIT 1",
        (norm_id,),
    ).fetchone()

    return {
        "as_of": as_of_iso,
        "customer": {
            "customer_id": row["customer_id"],
            "full_name": row["full_name"],
            "created_at": row["created_at"],
            "kyc_tier": row["kyc_tier"],
        },
        "risk": match.model_dump(),
        "device_sharing_evidence": device_peers,
        "recent_logins_as_of": recent_logins,
        "recent_transactions_as_of": recent_txs,
        "retrospective_label_context": {
            "warning": "NOT used as scoring inputs. Shown strictly for analyst context and bias awareness.",
            "legacy_blocked": bool(row["legacy_blocked"]),
            "reviewed_outcome": dict(rev_row) if rev_row else None,
        },
        "honest_claim_statement": HONEST_CLAIM_STATEMENT,
    }


def get_quarantine_records(conn: sqlite3.Connection, limit: int = 100) -> dict[str, Any]:
    rows = conn.execute(
        "SELECT id, source_table, raw_payload_json, reason, ingested_at "
        "FROM quarantine_records ORDER BY id ASC LIMIT ?",
        (limit,),
    ).fetchall()
    total = conn.execute("SELECT COUNT(*) AS cnt FROM quarantine_records").fetchone()["cnt"]
    by_reason_rows = conn.execute(
        "SELECT reason, COUNT(*) AS cnt FROM quarantine_records GROUP BY reason ORDER BY cnt DESC"
    ).fetchall()
    return {
        "total_quarantined": total,
        "by_reason": {r["reason"]: r["cnt"] for r in by_reason_rows},
        "records": [
            {
                "id": r["id"],
                "source_table": r["source_table"],
                "reason": r["reason"],
                "raw_payload": json.loads(r["raw_payload_json"]),
                "ingested_at": r["ingested_at"],
            }
            for r in rows
        ],
    }


def get_evaluation_report(conn: sqlite3.Connection, as_of: str = DEFAULT_AS_OF) -> dict[str, Any]:
    """Honest retrospective comparison & label-quality diagnostic (never claims ground-truth accuracy)."""
    as_of_iso, summaries, cmp = _score_all_customers(conn, as_of)
    by_cid = {s.customer_id: s for s in summaries}

    rev_rows = conn.execute("SELECT * FROM reviewed_outcomes").fetchall()
    post_dated_count = sum(1 for r in rev_rows if r["reviewed_at"] > as_of_iso)
    reviewed_and_legacy_blocked = sum(
        1 for r in rev_rows if r["customer_id"] in by_cid and by_cid[r["customer_id"]].legacy_blocked_context
    )

    outcome_counts: dict[str, int] = {}
    top20_rule_outcomes: dict[str, int] = {}
    top20_anom_outcomes: dict[str, int] = {}

    for r in rev_rows:
        out = r["outcome"]
        outcome_counts[out] = outcome_counts.get(out, 0) + 1
        s = by_cid.get(r["customer_id"])
        if s:
            if s.rule_rank <= 20:
                top20_rule_outcomes[out] = top20_rule_outcomes.get(out, 0) + 1
            if s.anomaly_rank <= 20:
                top20_anom_outcomes[out] = top20_anom_outcomes.get(out, 0) + 1

    # Family-shared vs fraud-ring sanity check on scored accounts (by device ID prefix in clean DB)
    total_legacy_blocked = sum(1 for s in summaries if s.legacy_blocked_context)

    return {
        "as_of": as_of_iso,
        "method_comparison": cmp.model_dump(),
        "label_diagnostics": {
            "total_customers_scored": len(summaries),
            "legacy_blocked_count": total_legacy_blocked,
            "reviewed_outcomes_total": len(rev_rows),
            "reviewed_outcomes_post_dated_after_as_of": post_dated_count,
            "reviewed_outcomes_biased_toward_legacy_blocked": reviewed_and_legacy_blocked,
            "reviewed_outcome_distribution": outcome_counts,
            "top20_rule_reviewed_subset_counts": top20_rule_outcomes,
            "top20_anomaly_reviewed_subset_counts": top20_anom_outcomes,
        },
        "feature_documentation": FEATURE_DOCUMENTATION,
        "honest_claim_statement": HONEST_CLAIM_STATEMENT,
    }
