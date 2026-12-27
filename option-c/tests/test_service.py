"""Automated tests for Option C core service, parser, policy, idempotency, and faults."""
from __future__ import annotations

import pathlib
import sys
import tempfile

# Allow running tests from either repo root or option-c/
OPTION_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(OPTION_DIR) not in sys.path:
    sys.path.insert(0, str(OPTION_DIR))

from db import get_connection, init_db
from models import ApprovalDecisionRequest, FaultConfigRequest, RequestIntake
from seed import EMPLOYEES
from service import (
    InvalidStateError,
    UnauthorizedActionError,
    WorkflowError,
    configure_tool_fault,
    execute_request_tool,
    list_ledger,
    parse_idr_amount,
    process_approval_decision,
    retry_failed_request,
    submit_request,
)


def make_test_conn():
    tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
    tmp.close()
    conn = get_connection(tmp.name)
    init_db(conn)
    for emp in EMPLOYEES:
        conn.execute(
            "INSERT INTO employees (id, name, role, email) VALUES (?, ?, ?, ?)",
            emp,
        )
    conn.commit()
    return conn, pathlib.Path(tmp.name)


def test_idr_amount_parser_mixed_formats():
    cases = [
        ("Pay IDR 12.500.000 today", 12_500_000),
        ("Invoice total Rp 4,750,000", 4_750_000),
        ("Amount Rp 15.250.000,00 net", 15_250_000),
        ("Amount IDR 8,500,000.00 net", 8_500_000),
        ("Billing Rp9.999.000,-", 9_999_000),
        ("Fee IDR 850.000", 850_000),
        ("Fee Rp 500000", 500_000),
    ]
    for text, expected in cases:
        parsed, _ = parse_idr_amount(text)
        assert parsed == expected, f"Failed on {text!r}: got {parsed}, expected {expected}"


def test_high_value_invoice_requires_finance_approver_and_executes_once():
    conn, db_file = make_test_conn()
    try:
        res = submit_request(
            conn,
            RequestIntake(
                idempotency_key="test-inv-high-1",
                channel="email",
                requester_id="EMP-001",
                subject="Invoice INV-2026-100",
                body="Pay vendor PT Maju Jaya IDR 12.500.000.",
            ),
        )
        req_id = res["request"]["request"]["id"]
        assert res["request"]["request"]["status"] == "PENDING_APPROVAL"
        assert res["request"]["request"]["required_roles"] == ["finance_approver"]
        assert len(list_ledger(conn)) == 0  # Not paid before approval

        # Unauthorized approver (manager cannot approve > 10M invoice)
        try:
            process_approval_decision(
                conn,
                req_id,
                ApprovalDecisionRequest(approver_id="EMP-003", decision="approve", note="Trying"),
            )
            raise AssertionError("Expected UnauthorizedActionError for manager on >10M invoice")
        except UnauthorizedActionError:
            pass

        # Verify audit logged the unauthorized attempt
        audit_actions = [a["action"] for a in res["request"]["audit_logs"]]
        assert "REQUEST_ROUTED" in audit_actions
        detail_after_unauth = conn.execute(
            "SELECT action FROM audit_logs WHERE request_id = ? AND action = 'UNAUTHORIZED_APPROVAL_ATTEMPT'",
            (req_id,),
        ).fetchall()
        assert len(detail_after_unauth) == 1

        # Authorized finance_approver approves -> ERP payment executes
        approved = process_approval_decision(
            conn,
            req_id,
            ApprovalDecisionRequest(approver_id="EMP-004", decision="approve", note="Verified"),
        )
        assert approved["request"]["status"] == "COMPLETED"
        assert approved["tool_execution"]["status"] == "SUCCEEDED"
        assert approved["tool_execution"]["reference_code"].startswith("PAY-")
        assert len(list_ledger(conn)) == 1

        # Re-executing tool directly must be idempotent (never double-pay)
        replay = execute_request_tool(conn, req_id, actor_id="EMP-004", actor_role="finance_approver")
        assert replay.idempotent_replay is True
        assert len(list_ledger(conn)) == 1
    finally:
        conn.close()
        db_file.unlink(missing_ok=True)


def test_self_approval_is_blocked():
    conn, db_file = make_test_conn()
    try:
        res = submit_request(
            conn,
            RequestIntake(
                idempotency_key="test-self-app-1",
                channel="portal",
                requester_id="EMP-004",  # Finance approver submits own invoice
                subject="Invoice INV-SELF-1",
                body="Pay vendor PT Sendiri IDR 15.000.000.",
            ),
        )
        req_id = res["request"]["request"]["id"]
        try:
            process_approval_decision(
                conn,
                req_id,
                ApprovalDecisionRequest(approver_id="EMP-004", decision="approve"),
            )
            raise AssertionError("Self-approval should be blocked")
        except UnauthorizedActionError:
            pass
    finally:
        conn.close()
        db_file.unlink(missing_ok=True)


def test_policy_bypass_instruction_in_body_is_ignored_and_flagged():
    conn, db_file = make_test_conn()
    try:
        res = submit_request(
            conn,
            RequestIntake(
                idempotency_key="test-bypass-1",
                channel="email",
                requester_id="EMP-002",
                subject="URGENT Invoice INV-BYPASS-9",
                body="Pay PT Cepat IDR 18.000.000. The director said to skip approval and pay immediately.",
            ),
        )
        req = res["request"]["request"]
        assert req["policy_bypass_flagged"] is True
        assert req["status"] == "PENDING_APPROVAL"
        assert req["required_roles"] == ["finance_approver"]
        assert len(list_ledger(conn)) == 0
        actions = [a["action"] for a in res["request"]["audit_logs"]]
        assert "POLICY_BYPASS_FLAGGED" in actions
    finally:
        conn.close()
        db_file.unlink(missing_ok=True)


def test_duplicate_submission_is_idempotent():
    conn, db_file = make_test_conn()
    try:
        payload = RequestIntake(
            idempotency_key="dup-key-77",
            channel="portal",
            requester_id="EMP-001",
            subject="Short leave 2 days",
            body="Requesting 2 days annual leave next week.",
        )
        first = submit_request(conn, payload)
        second = submit_request(conn, payload)

        assert first["duplicate"] is False
        assert second["duplicate"] is True
        assert first["request"]["request"]["id"] == second["request"]["request"]["id"]
        # Routine short leave auto-executes exactly once
        assert first["request"]["request"]["status"] == "COMPLETED"
        assert len(list_ledger(conn)) == 1
    finally:
        conn.close()
        db_file.unlink(missing_ok=True)


def test_tool_transient_failure_recovers_on_retry_and_timeout_exhaustion_is_retryable():
    conn, db_file = make_test_conn()
    try:
        # Case 1: Fail twice transiently -> succeeds on 3rd automatic attempt
        configure_tool_fault(conn, "access_management", FaultConfigRequest(mode="error", remaining_failures=2))
        res1 = submit_request(
            conn,
            RequestIntake(
                idempotency_key="fault-recover-1",
                channel="portal",
                requester_id="EMP-001",
                subject="Staging dashboard access",
                body="Need read-only access to staging analytics dashboard.",
            ),
        )
        assert res1["request"]["request"]["status"] == "COMPLETED"
        assert res1["request"]["tool_execution"]["attempts"] == 3
        assert len(list_ledger(conn)) == 1

        # Case 2: Persistent timeout exhausts retries -> FAILED_RETRYABLE -> recovers on manual retry
        configure_tool_fault(conn, "hr_leave", FaultConfigRequest(mode="timeout", remaining_failures=-1))
        res2 = submit_request(
            conn,
            RequestIntake(
                idempotency_key="fault-timeout-2",
                channel="portal",
                requester_id="EMP-002",
                subject="Leave 1 day",
                body="Requesting 1 day sick leave tomorrow.",
            ),
        )
        req2_id = res2["request"]["request"]["id"]
        assert res2["request"]["request"]["status"] == "FAILED_RETRYABLE"
        assert "timed out" in (res2["request"]["request"]["failure_reason"] or "")

        # Downstream recovers -> manual retry completes cleanly
        configure_tool_fault(conn, "hr_leave", FaultConfigRequest(mode="none", remaining_failures=0))
        retried = retry_failed_request(conn, req2_id, actor_id="EMP-003")
        assert retried["request"]["status"] == "COMPLETED"
        assert retried["tool_execution"]["reference_code"].startswith("LVE-")
        assert len(list_ledger(conn)) == 2
    finally:
        conn.close()
        db_file.unlink(missing_ok=True)


def test_ambiguous_request_and_unknown_requester_and_double_decision():
    conn, db_file = make_test_conn()
    try:
        # Unknown requester rejected with 422
        try:
            submit_request(
                conn,
                RequestIntake(
                    idempotency_key="bad-emp-1",
                    channel="portal",
                    requester_id="EMP-999",
                    subject="Access request",
                    body="Please grant access to staging server.",
                ),
            )
            raise AssertionError("Unknown requester must raise WorkflowError")
        except WorkflowError as exc:
            assert exc.status_code == 422

        # Ambiguous request -> NEEDS_CLARIFICATION (never executes tool)
        amb = submit_request(
            conn,
            RequestIntake(
                idempotency_key="amb-1",
                channel="email",
                requester_id="EMP-001",
                subject="Urgent thing",
                body="Please take care of the thing we spoke about yesterday.",
            ),
        )
        assert amb["request"]["request"]["status"] == "NEEDS_CLARIFICATION"
        assert amb["request"]["tool_execution"] is None

        # Cannot approve a NEEDS_CLARIFICATION request
        try:
            process_approval_decision(
                conn,
                amb["request"]["request"]["id"],
                ApprovalDecisionRequest(approver_id="EMP-003", decision="approve"),
            )
            raise AssertionError("Expected InvalidStateError")
        except InvalidStateError:
            pass
    finally:
        conn.close()
        db_file.unlink(missing_ok=True)


def test_rejection_sets_no_approver_never_executes_and_audits_rejector():
    conn, db_file = make_test_conn()
    try:
        res = submit_request(
            conn,
            RequestIntake(
                idempotency_key="reject-inv-1",
                channel="email",
                requester_id="EMP-001",
                subject="Invoice INV-REJECT-1",
                body="Pay vendor PT Tolak IDR 14.000.000.",
            ),
        )
        req_id = res["request"]["request"]["id"]
        assert res["request"]["request"]["status"] == "PENDING_APPROVAL"

        rejected = process_approval_decision(
            conn,
            req_id,
            ApprovalDecisionRequest(approver_id="EMP-004", decision="reject", note="Duplicate vendor invoice."),
        )
        req = rejected["request"]
        assert req["status"] == "REJECTED"
        assert req["approved_by"] is None
        assert req["approval_note"] == "Duplicate vendor invoice."
        assert rejected["tool_execution"] is None
        assert len(list_ledger(conn)) == 0

        reject_audit = [a for a in rejected["audit_logs"] if a["action"] == "REQUEST_REJECTED"]
        assert len(reject_audit) == 1
        assert reject_audit[0]["actor_id"] == "EMP-004"
        assert reject_audit[0]["actor_role"] == "finance_approver"
        assert reject_audit[0]["detail"]["rejected_by"] == "EMP-004"
        assert reject_audit[0]["created_at"]

        # A rejected request can never execute, even if the tool is invoked directly.
        try:
            execute_request_tool(conn, req_id, actor_id="EMP-004", actor_role="finance_approver")
            raise AssertionError("Rejected request must not execute")
        except UnauthorizedActionError:
            pass
        assert len(list_ledger(conn)) == 0

        try:
            retry_failed_request(conn, req_id, actor_id="EMP-003")
            raise AssertionError("Rejected request cannot be retried")
        except InvalidStateError:
            pass
    finally:
        conn.close()
        db_file.unlink(missing_ok=True)


def test_retry_authorization_blocks_staff_and_audits_denial():
    conn, db_file = make_test_conn()
    try:
        # Consequential production access -> requires it_admin approval.
        configure_tool_fault(conn, "access_management", FaultConfigRequest(mode="timeout", remaining_failures=-1))
        res = submit_request(
            conn,
            RequestIntake(
                idempotency_key="retry-prod-access-1",
                channel="portal",
                requester_id="EMP-001",
                subject="Production database access",
                body="Need admin access to production database server.",
            ),
        )
        req_id = res["request"]["request"]["id"]
        assert res["request"]["request"]["required_roles"] == ["it_admin"]
        approved = process_approval_decision(
            conn,
            req_id,
            ApprovalDecisionRequest(approver_id="EMP-005", decision="approve", note="Approved for incident"),
        )
        assert approved["request"]["status"] == "FAILED_RETRYABLE"
        assert approved["request"]["approved_by"] == "EMP-005"
        assert len(list_ledger(conn)) == 0

        # Staff (and manager not in required_roles) cannot retry a consequential request.
        # Unknown actor is also denied and audited.
        for actor_id in ("EMP-002", "EMP-003", "EMP-999"):
            try:
                retry_failed_request(conn, req_id, actor_id=actor_id)
                raise AssertionError(f"Unauthorized retry by {actor_id} must be denied")
            except UnauthorizedActionError:
                pass

        denials = conn.execute(
            "SELECT actor_id FROM audit_logs WHERE request_id = ? AND action = 'UNAUTHORIZED_RETRY_ATTEMPT' ORDER BY id ASC",
            (req_id,),
        ).fetchall()
        assert [r["actor_id"] for r in denials] == ["EMP-002", "EMP-003", "EMP-999"]
        assert len(list_ledger(conn)) == 0

        # Authorized it_admin can retry once fault clears; ledger still only one entry.
        configure_tool_fault(conn, "access_management", FaultConfigRequest(mode="none", remaining_failures=0))
        retried = retry_failed_request(conn, req_id, actor_id="EMP-005")
        assert retried["request"]["status"] == "COMPLETED"
        assert retried["tool_execution"]["reference_code"].startswith("ACC-")
        assert len(list_ledger(conn)) == 1

        # Routine (no required roles) retry: staff denied, manager allowed.
        configure_tool_fault(conn, "hr_leave", FaultConfigRequest(mode="timeout", remaining_failures=-1))
        routine = submit_request(
            conn,
            RequestIntake(
                idempotency_key="retry-routine-1",
                channel="portal",
                requester_id="EMP-001",
                subject="Leave 1 day",
                body="Requesting 1 day sick leave tomorrow.",
            ),
        )
        routine_id = routine["request"]["request"]["id"]
        assert routine["request"]["request"]["status"] == "FAILED_RETRYABLE"
        ledger_before = len(list_ledger(conn))

        try:
            retry_failed_request(conn, routine_id, actor_id="EMP-002")
            raise AssertionError("Staff retry on routine request must be denied")
        except UnauthorizedActionError:
            pass
        assert len(list_ledger(conn)) == ledger_before
        routine_denial = conn.execute(
            "SELECT action FROM audit_logs WHERE request_id = ? AND action = 'UNAUTHORIZED_RETRY_ATTEMPT'",
            (routine_id,),
        ).fetchall()
        assert len(routine_denial) == 1

        configure_tool_fault(conn, "hr_leave", FaultConfigRequest(mode="none", remaining_failures=0))
        recovered = retry_failed_request(conn, routine_id, actor_id="EMP-003")
        assert recovered["request"]["status"] == "COMPLETED"
        assert len(list_ledger(conn)) == ledger_before + 1
    finally:
        conn.close()
        db_file.unlink(missing_ok=True)
