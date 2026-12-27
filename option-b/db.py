"""SQLite persistence layer for Option B: Regulatory & Document Intelligence.

Stores approved documents, numbered sections with exact character offsets,
extracted obligations, and Q&A audit logs using parameterized SQL.
"""
from __future__ import annotations

import os
import pathlib
import sqlite3
from typing import Optional

DEFAULT_DB_PATH = str(pathlib.Path(__file__).resolve().parent / "data" / "option_b.db")


def get_db_path() -> str:
    return os.environ.get("OPTION_B_DB_PATH", DEFAULT_DB_PATH)


def get_connection(db_path: Optional[str] = None) -> sqlite3.Connection:
    path = db_path or get_db_path()
    pathlib.Path(path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db(conn: sqlite3.Connection) -> None:
    """Create tables idempotently."""
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS documents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            doc_code TEXT UNIQUE NOT NULL,
            title TEXT NOT NULL,
            issuer TEXT NOT NULL,
            access_level TEXT NOT NULL CHECK (access_level IN ('public', 'internal', 'restricted')),
            effective_date TEXT NOT NULL,
            content TEXT NOT NULL,
            injection_flagged INTEGER NOT NULL DEFAULT 0,
            injection_patterns_json TEXT NOT NULL DEFAULT '[]',
            extractor_status TEXT NOT NULL DEFAULT 'OK',
            extractor_error TEXT,
            created_at TEXT NOT NULL
        );

        -- Every numbered clause is persisted with exact source offsets for traceability & retrieval.
        CREATE TABLE IF NOT EXISTS sections (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            document_id INTEGER NOT NULL,
            section_ref TEXT NOT NULL,
            text TEXT NOT NULL,
            start_offset INTEGER NOT NULL,
            end_offset INTEGER NOT NULL,
            modality TEXT NOT NULL,
            is_injection INTEGER NOT NULL DEFAULT 0,
            FOREIGN KEY (document_id) REFERENCES documents(id) ON DELETE CASCADE
        );

        -- Obligations register (mandatory obligations & prohibitions only, never permissions/guidance).
        CREATE TABLE IF NOT EXISTS obligations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            document_id INTEGER NOT NULL,
            section_ref TEXT NOT NULL,
            modality TEXT NOT NULL CHECK (modality IN ('obligation', 'prohibition')),
            exact_wording TEXT NOT NULL,
            start_offset INTEGER NOT NULL,
            end_offset INTEGER NOT NULL,
            deadline_raw TEXT,
            deadline_normalized TEXT,
            confidence REAL NOT NULL,
            uncertainty_note TEXT,
            extractor_version TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (document_id) REFERENCES documents(id) ON DELETE CASCADE
        );

        -- Audit log of Q&A queries and enforced access scopes.
        CREATE TABLE IF NOT EXISTS qa_audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            role TEXT NOT NULL,
            allowed_levels_json TEXT NOT NULL,
            question TEXT NOT NULL,
            status TEXT NOT NULL,
            cited_doc_codes_json TEXT NOT NULL,
            security_notes_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        """
    )
    conn.commit()
