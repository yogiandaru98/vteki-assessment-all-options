"""SQLite persistence layer for Option A: Fraud & Risk Intelligence.

Uses explicit parameterized SQL with primary/unique keys so re-running ingestion
is strictly idempotent (zero double counting) and malformed rows are persisted
in `quarantine_records` with explicit rejection reasons.
"""
from __future__ import annotations

import os
import pathlib
import sqlite3
from typing import Optional

DEFAULT_DB_PATH = str(pathlib.Path(__file__).resolve().parent / "data" / "option_a.db")


def get_db_path() -> str:
    return os.environ.get("OPTION_A_DB_PATH", DEFAULT_DB_PATH)


def get_connection(db_path: Optional[str] = None) -> sqlite3.Connection:
    path = db_path or get_db_path()
    pathlib.Path(path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db(conn: sqlite3.Connection) -> None:
    """Create all Option A tables idempotently."""
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS customers (
            customer_id TEXT PRIMARY KEY,
            full_name TEXT NOT NULL,
            created_at TEXT NOT NULL,
            kyc_tier TEXT NOT NULL,
            legacy_blocked INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS devices (
            device_id TEXT PRIMARY KEY,
            device_type TEXT NOT NULL,
            os_family TEXT NOT NULL,
            first_seen_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS login_events (
            login_id TEXT PRIMARY KEY,
            customer_id TEXT NOT NULL,
            device_id TEXT NOT NULL,
            event_ts TEXT NOT NULL,
            success INTEGER NOT NULL CHECK (success IN (0, 1)),
            ip_country TEXT NOT NULL,
            FOREIGN KEY (customer_id) REFERENCES customers(customer_id),
            FOREIGN KEY (device_id) REFERENCES devices(device_id)
        );

        CREATE TABLE IF NOT EXISTS transactions (
            tx_id TEXT PRIMARY KEY,
            customer_id TEXT NOT NULL,
            device_id TEXT NOT NULL,
            event_ts TEXT NOT NULL,
            tx_type TEXT NOT NULL CHECK (tx_type IN ('top_up', 'purchase', 'transfer')),
            amount_idr INTEGER NOT NULL CHECK (amount_idr > 0),
            merchant_category TEXT NOT NULL,
            FOREIGN KEY (customer_id) REFERENCES customers(customer_id),
            FOREIGN KEY (device_id) REFERENCES devices(device_id)
        );

        -- Post-dated, scarce manual reviews. Stored ONLY for retrospective evaluation context,
        -- NEVER joined into point-in-time scoring features.
        CREATE TABLE IF NOT EXISTS reviewed_outcomes (
            review_id TEXT PRIMARY KEY,
            customer_id TEXT NOT NULL,
            outcome TEXT NOT NULL CHECK (outcome IN ('confirmed_fraud', 'confirmed_legitimate', 'inconclusive')),
            reviewed_at TEXT NOT NULL,
            reviewer_note TEXT NOT NULL
        );

        -- Quarantined invalid records with explicit reason. row_hash UNIQUE guarantees idempotent re-ingestion.
        CREATE TABLE IF NOT EXISTS quarantine_records (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source_table TEXT NOT NULL,
            row_hash TEXT UNIQUE NOT NULL,
            raw_payload_json TEXT NOT NULL,
            reason TEXT NOT NULL,
            ingested_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS ingestion_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_at TEXT NOT NULL,
            summary_json TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_logins_cust_ts ON login_events(customer_id, event_ts);
        CREATE INDEX IF NOT EXISTS idx_logins_dev_ts ON login_events(device_id, event_ts);
        CREATE INDEX IF NOT EXISTS idx_tx_cust_ts ON transactions(customer_id, event_ts);
        CREATE INDEX IF NOT EXISTS idx_tx_dev_ts ON transactions(device_id, event_ts);
        """
    )
    conn.commit()
