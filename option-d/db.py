"""SQLite persistence layer for Option D: Data Governance & Privacy Intelligence.

Hard privacy invariant:
- No table stores raw sensitive sample values from scanned CSV files.
- `column_profiles` and `findings` store ONLY aggregate statistics, structural pattern
  hit rates, masked format descriptors (never raw values), confidence scores, and
  explicit uncertainty/false-positive rationale.
"""
from __future__ import annotations

import os
import pathlib
import sqlite3
from typing import Optional

DEFAULT_DB_PATH = str(pathlib.Path(__file__).resolve().parent / "data" / "option_d.db")


def get_db_path() -> str:
    return os.environ.get("OPTION_D_DB_PATH", DEFAULT_DB_PATH)


def get_connection(db_path: Optional[str] = None) -> sqlite3.Connection:
    path = db_path or get_db_path()
    pathlib.Path(path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db(conn: sqlite3.Connection) -> None:
    """Create all governance tables idempotently."""
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS data_sources (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source_code TEXT UNIQUE NOT NULL,
            name TEXT NOT NULL,
            source_type TEXT NOT NULL,
            file_path TEXT NOT NULL,
            access_scope TEXT NOT NULL,
            owner TEXT,
            description TEXT,
            row_count INTEGER NOT NULL DEFAULT 0,
            column_count INTEGER NOT NULL DEFAULT 0,
            highest_sensitivity TEXT NOT NULL DEFAULT 'public',
            last_scanned_at TEXT,
            created_at TEXT NOT NULL
        );

        -- Aggregate column profiling ONLY (zero raw cell values).
        CREATE TABLE IF NOT EXISTS column_profiles (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source_id INTEGER NOT NULL,
            column_name TEXT NOT NULL,
            inferred_type TEXT NOT NULL,
            row_count INTEGER NOT NULL,
            non_null_count INTEGER NOT NULL,
            null_ratio REAL NOT NULL,
            distinct_count INTEGER NOT NULL,
            min_len INTEGER NOT NULL,
            max_len INTEGER NOT NULL,
            pattern_stats_json TEXT NOT NULL,
            sensitivity_level TEXT NOT NULL,
            false_positive_notes_json TEXT NOT NULL DEFAULT '[]',
            scanned_at TEXT NOT NULL,
            UNIQUE(source_id, column_name),
            FOREIGN KEY (source_id) REFERENCES data_sources(id) ON DELETE CASCADE
        );

        -- Persisted PII & sensitive-data findings WITHOUT raw sample values.
        CREATE TABLE IF NOT EXISTS findings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source_id INTEGER NOT NULL,
            column_name TEXT NOT NULL,
            pii_category TEXT NOT NULL,
            sensitivity_level TEXT NOT NULL,
            confidence REAL NOT NULL,
            uncertainty_note TEXT,
            evidence_summary TEXT NOT NULL,
            matched_row_count INTEGER NOT NULL,
            match_ratio REAL NOT NULL,
            status TEXT NOT NULL DEFAULT 'open',
            assigned_to TEXT,
            remediation_action TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            UNIQUE(source_id, column_name, pii_category),
            FOREIGN KEY (source_id) REFERENCES data_sources(id) ON DELETE CASCADE
        );

        -- Simple governance policy evaluations per source.
        CREATE TABLE IF NOT EXISTS policy_violations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source_id INTEGER NOT NULL,
            policy_id TEXT NOT NULL,
            severity TEXT NOT NULL,
            summary TEXT NOT NULL,
            affected_columns_json TEXT NOT NULL,
            evaluated_at TEXT NOT NULL,
            UNIQUE(source_id, policy_id),
            FOREIGN KEY (source_id) REFERENCES data_sources(id) ON DELETE CASCADE
        );

        -- Append-only audit trail for every human review & remediation decision.
        CREATE TABLE IF NOT EXISTS review_audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            finding_id INTEGER NOT NULL,
            reviewer_id TEXT NOT NULL,
            action TEXT NOT NULL,
            previous_status TEXT NOT NULL,
            new_status TEXT NOT NULL,
            assigned_to TEXT,
            remediation_action TEXT,
            note TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (finding_id) REFERENCES findings(id) ON DELETE CASCADE
        );
        """
    )
    conn.commit()
