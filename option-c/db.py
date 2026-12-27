"""SQLite persistence layer for Option C.

Uses explicit parameterized SQL (sqlite3 stdlib) so every state transition,
uniqueness invariant, and audit record is transparent during live debugging.
"""
from __future__ import annotations

import os
import pathlib
import sqlite3
from typing import Optional

DEFAULT_DB_PATH = str(pathlib.Path(__file__).resolve().parent / "data" / "option_c.db")


def get_db_path() -> str:
    return os.environ.get("OPTION_C_DB_PATH", DEFAULT_DB_PATH)


def get_connection(db_path: Optional[str] = None) -> sqlite3.Connection:
    path = db_path or get_db_path()
    pathlib.Path(path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db(conn: sqlite3.Connection) -> None:
    """Create all tables idempotently."""
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS employees (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            role TEXT NOT NULL,
            email TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS requests (
            id TEXT PRIMARY KEY,
            idempotency_key TEXT UNIQUE NOT NULL,
            channel TEXT NOT NULL,
            requester_id TEXT NOT NULL,
            subject TEXT NOT NULL,
            body TEXT NOT NULL,
            attachment_text TEXT,
            category TEXT NOT NULL,
            extracted_json TEXT NOT NULL,
            is_consequential INTEGER NOT NULL,
            required_roles_json TEXT NOT NULL,
            policy_rule_id TEXT NOT NULL,
            policy_reason TEXT NOT NULL,
            tool_name TEXT,
            status TEXT NOT NULL,
            policy_bypass_flagged INTEGER NOT NULL DEFAULT 0,
            approved_by TEXT,
            approval_note TEXT,
            failure_reason TEXT,
            retry_count INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            FOREIGN KEY (requester_id) REFERENCES employees(id)
        );

        -- Enforces at most one execution record per (request_id, tool_name).
        CREATE TABLE IF NOT EXISTS tool_executions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            request_id TEXT NOT NULL,
            tool_name TEXT NOT NULL,
            execution_key TEXT UNIQUE NOT NULL,
            status TEXT NOT NULL,
            attempts INTEGER NOT NULL DEFAULT 0,
            reference_code TEXT,
            response_json TEXT,
            error_message TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            FOREIGN KEY (request_id) REFERENCES requests(id)
        );

        -- Simulated downstream system ledger. Enforces downstream idempotency by execution_key.
        CREATE TABLE IF NOT EXISTS mock_tool_ledger (
            execution_key TEXT PRIMARY KEY,
            tool_name TEXT NOT NULL,
            request_id TEXT NOT NULL,
            reference_code TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            executed_at TEXT NOT NULL
        );

        -- Persisted fault-injection settings for deterministic failure & timeout demos/tests.
        CREATE TABLE IF NOT EXISTS tool_faults (
            tool_name TEXT PRIMARY KEY,
            mode TEXT NOT NULL,
            remaining_failures INTEGER NOT NULL DEFAULT 0
        );

        -- Append-only audit trail: who, what, when, transition, and structured detail.
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            request_id TEXT NOT NULL,
            actor_id TEXT NOT NULL,
            actor_role TEXT NOT NULL,
            action TEXT NOT NULL,
            previous_status TEXT,
            new_status TEXT,
            detail_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        """
    )
    conn.commit()
