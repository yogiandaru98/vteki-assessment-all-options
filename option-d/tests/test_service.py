"""Automated service-layer tests for Option D: Data Governance & Privacy Intelligence."""
from __future__ import annotations

import csv
import json
import logging
import pathlib
import sys
import tempfile

OPTION_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(OPTION_DIR) not in sys.path:
    sys.path.insert(0, str(OPTION_DIR))

from db import get_connection
from models import FindingReviewRequest
from seed import seed_database
from service import (
    GovernanceError,
    _is_uninformative_name,
    get_finding_detail,
    get_source_detail,
    is_valid_nik_structure,
    list_all_violations,
    list_audit_logs,
    list_findings,
    list_sources,
    review_finding,
    scan_source,
)


def make_seeded_conn():
    tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
    tmp.close()
    seed_database(db_path=tmp.name, reset=True)
    return get_connection(tmp.name), pathlib.Path(tmp.name)


def test_false_positive_16_digit_order_number_is_not_classified_as_nik():
    # Direct unit test of structural NIK validator
    assert is_valid_nik_structure("3171051508920001") is True  # Valid Jakarta male DOB 15-08-1992
    assert is_valid_nik_structure("3201025506900002") is True  # Valid West Java female (15+40=55)
    assert is_valid_nik_structure("9900203919000001") is False  # Invalid province 99 + day 39 + month 19

    conn, db_file = make_seeded_conn()
    try:
        orders = get_source_detail(conn, "SRC-ORDERS")
        # order_number MUST NOT be flagged as national_id_nik
        order_nik_findings = [
            f for f in orders["findings"]
            if f["column_name"] == "order_number" and f["pii_category"] == "national_id_nik"
        ]
        assert order_nik_findings == [], "16-digit order_number was falsely classified as NIK!"

        # False-positive suppression note must be recorded in column profile
        ord_prof = next(c for c in orders["column_profiles"] if c["column_name"] == "order_number")
        assert ord_prof["pattern_stats"]["digits_16_match_ratio"] == 1.0
        assert ord_prof["pattern_stats"]["valid_nik_structure_ratio"] == 0.0
        assert any("Suppressed false positive" in n for n in ord_prof["false_positive_notes"])
    finally:
        conn.close()
        db_file.unlink(missing_ok=True)


def test_uninformative_column_name_detector_positive_and_negative_names():
    placeholders = ["col_x", "attr_7", "field_9", "var_1", "c2", "f2", "x_3", "data", "val", "COL_1", "field-3"]
    for name in placeholders:
        assert _is_uninformative_name(name) is True, f"Expected placeholder name to match: {name!r}"

    ordinary = ["code", "city", "customer", "field_name", "customer_ref", "value", "column_a", "x_coordinate"]
    for name in ordinary:
        assert _is_uninformative_name(name) is False, f"Ordinary column name must not match: {name!r}"


def test_uninformative_column_names_and_ambiguous_freetext_detected():
    conn, db_file = make_seeded_conn()
    try:
        crm = get_source_detail(conn, "SRC-CRM")
        hr = get_source_detail(conn, "SRC-HR")
        orders = get_source_detail(conn, "SRC-ORDERS")
        logs = get_source_detail(conn, "SRC-LOGS")

        # Uninformative column names hiding PII MUST be detected
        assert any(f["column_name"] == "attr_7" and f["pii_category"] == "national_id_nik" for f in crm["findings"])
        assert any(f["column_name"] == "col_x" and f["pii_category"] == "national_id_nik" for f in hr["findings"])
        assert any(f["column_name"] == "field_9" and f["pii_category"] == "phone_number" for f in orders["findings"])

        # Ambiguous free-text columns must be flagged with moderate confidence + uncertainty note
        notes_f = next(f for f in crm["findings"] if f["column_name"] == "support_notes")
        assert notes_f["pii_category"] == "embedded_email_in_freetext"
        assert 0.4 <= notes_f["confidence"] <= 0.8
        assert notes_f["uncertainty_note"] is not None

        log_f = next(f for f in logs["findings"] if f["column_name"] == "message")
        assert log_f["pii_category"] == "embedded_email_in_freetext"

        # Quasi-identifier combination (date_of_birth + postal_code) flagged in CRM
        assert any(f["pii_category"] == "quasi_identifier_combination" for f in crm["findings"])
    finally:
        conn.close()
        db_file.unlink(missing_ok=True)


def test_missing_metadata_and_access_policies_evaluated():
    conn, db_file = make_seeded_conn()
    try:
        violations = list_all_violations(conn)
        pol_pairs = {(v["source_code"], v["policy_id"]) for v in violations}

        assert ("SRC-CRM", "POL-ACCESS-RESTRICTED") in pol_pairs  # attr_7 NIK in all_staff source
        assert ("SRC-CRM", "POL-META-MISSING-DESCRIPTION") in pol_pairs
        assert ("SRC-ORDERS", "POL-META-MISSING-OWNER") in pol_pairs
        assert ("SRC-LOGS", "POL-LOG-PII-EXPOSURE") in pol_pairs
        assert ("SRC-LOGS", "POL-META-MISSING-OWNER") in pol_pairs
        assert ("SRC-LOGS", "POL-META-MISSING-DESCRIPTION") in pol_pairs
        # HR is properly restricted and documented -> should NOT trigger broad-access violation
        assert ("SRC-HR", "POL-ACCESS-RESTRICTED") not in pol_pairs
    finally:
        conn.close()
        db_file.unlink(missing_ok=True)


def test_review_remediation_workflow_and_audit_trail():
    conn, db_file = make_seeded_conn()
    try:
        findings = list_findings(conn, source_code="SRC-CRM")
        target = next(f for f in findings if f["column_name"] == "attr_7")

        # Assign without assignee -> 422
        try:
            review_finding(
                conn,
                target["id"],
                FindingReviewRequest(reviewer_id="dpo-sari", action="assign", note="Need owner"),
            )
            raise AssertionError("Assign without assigned_to must fail")
        except GovernanceError as exc:
            assert exc.status_code == 422

        # Confirm -> Assign -> Remediate
        r1 = review_finding(
            conn,
            target["id"],
            FindingReviewRequest(reviewer_id="dpo-sari", action="confirm", note="Confirmed NIK in CRM export."),
        )
        assert r1["finding"]["status"] == "confirmed"

        r2 = review_finding(
            conn,
            target["id"],
            FindingReviewRequest(
                reviewer_id="dpo-sari",
                action="assign",
                assigned_to="data-eng@fictional-corp.test",
                remediation_action="Drop attr_7 from all_staff CRM view and restrict to KYC vault",
                note="Priority P1",
            ),
        )
        assert r2["finding"]["status"] == "assigned"
        assert r2["finding"]["assigned_to"] == "data-eng@fictional-corp.test"
        assert len(r2["audit_logs"]) == 2
        assert r2["audit_logs"][0]["previous_status"] == "open"
        assert r2["audit_logs"][0]["new_status"] == "confirmed"
        assert r2["audit_logs"][1]["previous_status"] == "confirmed"
        assert r2["audit_logs"][1]["new_status"] == "assigned"
        assert len(list_audit_logs(conn)) >= 2
    finally:
        conn.close()
        db_file.unlink(missing_ok=True)


def test_zero_raw_pii_leakage_in_db_api_and_logs():
    """HARD SECURITY INVARIANT: zero raw NIKs, emails, or phones from CSVs may appear in DB, outputs, or logs."""
    conn, db_file = make_seeded_conn()
    try:
        # Collect every raw sensitive value from the generated synthetic CSVs
        sources_dir = OPTION_DIR / "data" / "sources"
        raw_sensitive_values: set[str] = set()
        for fname, cols in [
            ("crm_customers.csv", ["email", "phone_number", "attr_7"]),
            ("hr_employees.csv", ["work_email", "col_x", "bank_account_no"]),
            ("orders.csv", ["field_9"]),
        ]:
            with (sources_dir / fname).open("r", encoding="utf-8") as f:
                for row in csv.DictReader(f):
                    for col in cols:
                        val = (row.get(col) or "").strip()
                        if val:
                            raw_sensitive_values.add(val)

        # Also collect leaked emails inside app_logs.csv
        with (sources_dir / "app_logs.csv").open("r", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                if "user_leak_" in row["message"]:
                    for tok in row["message"].split():
                        if "@" in tok:
                            raw_sensitive_values.add(tok)

        assert len(raw_sensitive_values) >= 150

        # Capture logs while rescanning all sources
        captured_logs: list[str] = []

        class ListHandler(logging.Handler):
            def emit(self, record: logging.LogRecord) -> None:
                captured_logs.append(self.format(record))

        gov_logger = logging.getLogger("option_d.governance")
        handler = ListHandler()
        gov_logger.addHandler(handler)
        gov_logger.setLevel(logging.DEBUG)
        try:
            for sc in ("SRC-CRM", "SRC-HR", "SRC-ORDERS", "SRC-LOGS"):
                scan_source(conn, sc)
        finally:
            gov_logger.removeHandler(handler)

        # Dump EVERY table in SQLite + API payloads + captured logs into searchable blobs
        db_dump_parts = []
        for tbl in ("data_sources", "column_profiles", "findings", "policy_violations", "review_audit_logs"):
            for r in conn.execute(f"SELECT * FROM {tbl}").fetchall():
                db_dump_parts.append(json.dumps(dict(r)))
        db_blob = "\n".join(db_dump_parts)

        api_blob = json.dumps(
            {
                "sources": list_sources(conn),
                "findings": list_findings(conn),
                "violations": list_all_violations(conn),
                "details": [get_source_detail(conn, sc) for sc in ("SRC-CRM", "SRC-HR", "SRC-ORDERS", "SRC-LOGS")],
            }
        )
        log_blob = "\n".join(captured_logs)

        for secret in raw_sensitive_values:
            assert secret not in db_blob, f"RAW PII LEAKED INTO SQLITE DB: {secret[:4]}***"
            assert secret not in api_blob, f"RAW PII LEAKED INTO API OUTPUT: {secret[:4]}***"
            assert secret not in log_blob, f"RAW PII LEAKED INTO LOGS: {secret[:4]}***"

        # Also verify no unsupported "compliant" compliance claim exists in outputs
        assert "is compliant" not in api_blob.lower()
        assert "certified compliant" not in api_blob.lower()
    finally:
        conn.close()
        db_file.unlink(missing_ok=True)
