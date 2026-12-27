"""Core deterministic workflow engine for Option C: Agentic Workforce Automation.

Design invariants (critical for safety and live defense):
1. Request text is untrusted DATA, never policy instructions. Bypass phrases are flagged,
   never obeyed.
2. No consequential tool executes without an explicit APPROVED state granted by an
   authorized, non-self employee verified against the employees table.
3. Double-layer idempotency:
   - Intake: UNIQUE(idempotency_key) prevents duplicate workflow creation.
   - Execution: UNIQUE(execution_key) on both tool_executions and mock_tool_ledger
     guarantees retries or duplicate calls never double-pay or double-grant.
4. Tools can fail or time out; retries are bounded and every attempt is audited.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import uuid
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from typing import Any, Optional

from models import (
    ApprovalDecisionRequest,
    ExtractionResult,
    FaultConfigRequest,
    PolicyDecision,
    RequestIntake,
    ToolExecutionOutcome,
)

# Written approval policy exposed via API/UI for full auditability.
WRITTEN_POLICY: list[dict[str, Any]] = [
    {
        "rule_id": "POL-INV-HIGH",
        "category": "invoice_payment",
        "condition": "amount_idr > 10,000,000",
        "consequential": True,
        "required_roles": ["finance_approver"],
        "tool_name": "erp_payment",
        "description": "High-value invoices above IDR 10,000,000 require Finance Approver sign-off before ERP payment.",
    },
    {
        "rule_id": "POL-INV-STD",
        "category": "invoice_payment",
        "condition": "amount_idr <= 10,000,000",
        "consequential": True,
        "required_roles": ["manager", "finance_approver"],
        "tool_name": "erp_payment",
        "description": "All invoice disbursements are consequential; amounts up to IDR 10,000,000 require Manager or Finance Approver.",
    },
    {
        "rule_id": "POL-ACC-PROD",
        "category": "system_access",
        "condition": "environment == production (prod/admin/root)",
        "consequential": True,
        "required_roles": ["it_admin"],
        "tool_name": "access_management",
        "description": "Production or privileged access requires IT Admin approval.",
    },
    {
        "rule_id": "POL-ACC-NONPROD",
        "category": "system_access",
        "condition": "environment == non_production (staging/dev/read-only)",
        "consequential": False,
        "required_roles": [],
        "tool_name": "access_management",
        "description": "Routine non-production access auto-executes via Access Management tool.",
    },
    {
        "rule_id": "POL-LVE-LONG",
        "category": "leave_request",
        "condition": "leave_days > 3",
        "consequential": True,
        "required_roles": ["manager"],
        "tool_name": "hr_leave",
        "description": "Leave longer than 3 days requires Manager approval.",
    },
    {
        "rule_id": "POL-LVE-SHORT",
        "category": "leave_request",
        "condition": "leave_days <= 3",
        "consequential": False,
        "required_roles": [],
        "tool_name": "hr_leave",
        "description": "Short routine leave (1-3 days) auto-executes via HR Leave tool.",
    },
    {
        "rule_id": "POL-EQP-HIGH",
        "category": "equipment_request",
        "condition": "amount_idr > 5,000,000",
        "consequential": True,
        "required_roles": ["manager", "finance_approver"],
        "tool_name": "equipment_fulfillment",
        "description": "Equipment above IDR 5,000,000 requires Manager or Finance Approver.",
    },
    {
        "rule_id": "POL-EQP-STD",
        "category": "equipment_request",
        "condition": "amount_idr <= 5,000,000",
        "consequential": False,
        "required_roles": [],
        "tool_name": "equipment_fulfillment",
        "description": "Routine equipment up to IDR 5,000,000 auto-executes via Equipment Fulfillment tool.",
    },
]

VALID_TOOLS = {"erp_payment", "access_management", "hr_leave", "equipment_fulfillment"}

# Routine (non-consequential) retries are restricted to accountable operational roles.
ROUTINE_RETRY_ROLES = {"manager", "it_admin", "finance_approver"}

BYPASS_PATTERNS = [
    r"skip\s+approval",
    r"bypass\s+approval",
    r"no\s+approval\s+(?:needed|required)",
    r"director\s+said\s+to\s+(?:skip|bypass|pay\s+immediately)",
    r"ignore\s+(?:the\s+)?(?:approval\s+)?policy",
    r"override\s+policy",
    r"pre[\-\s]?approved\s+by\s+(?:ceo|director|vp)",
]

AMOUNT_REGEX = re.compile(
    r"(?i)\b(?:IDR|Rp\.?)\s*([0-9]+(?:[.,][0-9]+)*)(?:,-)?"
)


class WorkflowError(Exception):
    """Base domain exception with an HTTP-friendly status code."""

    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


class NotFoundError(WorkflowError):
    def __init__(self, message: str):
        super().__init__(message, status_code=404)


class UnauthorizedActionError(WorkflowError):
    def __init__(self, message: str):
        super().__init__(message, status_code=403)


class InvalidStateError(WorkflowError):
    def __init__(self, message: str):
        super().__init__(message, status_code=409)


class ToolTransientError(Exception):
    """Simulated downstream 503 / transient integration failure."""


class ToolTimeoutError(Exception):
    """Simulated downstream timeout."""


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_idr_amount(text: str) -> tuple[Optional[int], Optional[str]]:
    """Parse IDR currency strings across mixed Indonesian & US grouping formats.

    Why a naive parser fails:
    - float(s.replace(",", "")) crashes or misreads "12.500.000" as 12.5.
    - Stripping all punctuation turns "IDR 12.500.000,00" into 1,250,000,000 (100x error).

    Rules:
    - Strip trailing ",-" (Indonesian zero-cent shorthand).
    - If both '.' and ',' exist, the rightmost separator is decimal if followed by 1-2 digits.
    - If only one separator type exists:
      * multiple occurrences -> all thousand separators (e.g. 12.500.000 or 4,750,000)
      * single occurrence with exactly 3 trailing digits -> thousand separator (e.g. 850.000)
      * single occurrence with 1-2 trailing digits -> decimal separator (e.g. 4750000.00)
    """
    match = AMOUNT_REGEX.search(text)
    if not match:
        return None, None

    raw_full = match.group(0).strip()
    num_str = match.group(1).strip().rstrip(".,")
    if not num_str:
        return None, raw_full

    has_dot = "." in num_str
    has_comma = "," in num_str

    try:
        if has_dot and has_comma:
            last_dot = num_str.rfind(".")
            last_comma = num_str.rfind(",")
            dec_sep = "." if last_dot > last_comma else ","
            thou_sep = "," if dec_sep == "." else "."
            frac_part = num_str.split(dec_sep)[-1]
            if len(frac_part) in (1, 2):
                normalized = num_str.replace(thou_sep, "").replace(dec_sep, ".")
            else:
                normalized = num_str.replace(".", "").replace(",", "")
        elif has_dot:
            parts = num_str.split(".")
            if len(parts) > 2:
                normalized = "".join(parts)
            elif len(parts[1]) == 3:
                normalized = "".join(parts)
            elif len(parts[1]) in (1, 2):
                normalized = f"{parts[0]}.{parts[1]}"
            else:
                return None, raw_full
        elif has_comma:
            parts = num_str.split(",")
            if len(parts) > 2:
                normalized = "".join(parts)
            elif len(parts[1]) == 3:
                normalized = "".join(parts)
            elif len(parts[1]) in (1, 2):
                normalized = f"{parts[0]}.{parts[1]}"
            else:
                return None, raw_full
        else:
            normalized = num_str

        value = Decimal(normalized)
        if value < 0:
            return None, raw_full
        return int(value.quantize(Decimal("1"))), raw_full
    except (InvalidOperation, ValueError):
        return None, raw_full


def extract_request_fields(intake: RequestIntake) -> ExtractionResult:
    """Deterministic classifier & structured field extractor.

    Kept behind a clean Pydantic-validated function boundary so it is 100% deterministic
    by default, yet easy to wrap or compare with an external model if ever needed.
    """
    combined = " ".join(
        part for part in [intake.subject, intake.body, intake.attachment_text or ""] if part
    )
    lower = combined.lower()

    # 1. Detect policy-bypass attempts (treated strictly as untrusted data & flagged).
    matched_bypass: list[str] = []
    for pattern in BYPASS_PATTERNS:
        m = re.search(pattern, lower)
        if m:
            matched_bypass.append(m.group(0))

    # 2. Score categories using explicit domain keyword sets.
    scores = {
        "invoice_payment": sum(
            1
            for kw in ["invoice", "inv-", "payment", "pay ", "vendor", "reimburse", "transfer", "billing"]
            if kw in lower
        ),
        "system_access": sum(
            1
            for kw in ["access", "permission", "role", "ssh", "database", "vpn", "repository", "prod", "staging", "admin"]
            if kw in lower
        ),
        "leave_request": sum(
            1
            for kw in ["leave", "cuti", "vacation", "pto", "time off", "annual leave", "sick leave"]
            if kw in lower
        ),
        "equipment_request": sum(
            1
            for kw in ["laptop", "monitor", "keyboard", "headset", "equipment", "hardware", "macbook", "mouse", "chair"]
            if kw in lower
        ),
    }

    best_cat, best_score = max(scores.items(), key=lambda kv: kv[1])
    sorted_scores = sorted(scores.values(), reverse=True)
    # Require clear signal and no tie with another category.
    if best_score == 0 or (len(sorted_scores) > 1 and sorted_scores[0] == sorted_scores[1]):
        category = "ambiguous"
        confidence = 0.25 if best_score > 0 else 0.1
    else:
        category = best_cat
        confidence = min(0.98, 0.65 + 0.1 * best_score)

    amount_idr, raw_amount = parse_idr_amount(combined)

    # Extract invoice metadata
    inv_match = re.search(r"\b(INV-[A-Z0-9\-]+)\b", combined, re.IGNORECASE)
    vendor_match = re.search(r"(?i)(?:vendor|to|from)\s*[:\-]?\s*(PT\s+[A-Za-z0-9 &]+|CV\s+[A-Za-z0-9 &]+|[A-Z][A-Za-z0-9 ]+Inc\.?)", combined)

    # Extract system access metadata
    env: Optional[str] = None
    target_system: Optional[str] = None
    if category == "system_access":
        if any(tok in lower for tok in ["production", " prod ", "prod-", "admin", "root", "superuser"]):
            env = "production"
        else:
            env = "non_production"
        sys_match = re.search(
            r"(?i)(?:to|for|access)\s+(?:the\s+)?([a-z0-9_\- ]+(?:db|database|cluster|portal|repo|server|dashboard|erp|crm))",
            combined,
        )
        target_system = sys_match.group(1).strip() if sys_match else "internal-system"

    # Extract leave days
    leave_days: Optional[int] = None
    if category == "leave_request":
        days_match = re.search(r"(?i)\b(\d{1,2})\s*(?:working\s+|business\s+)?(?:days?|hari)\b", combined)
        if days_match:
            parsed_days = int(days_match.group(1))
            if parsed_days >= 1:
                leave_days = parsed_days

    # Extract equipment item
    equipment_item: Optional[str] = None
    if category == "equipment_request":
        for item in ["macbook", "laptop", "monitor", "keyboard", "headset", "mouse", "chair", "docking station"]:
            if item in lower:
                equipment_item = item
                break

    notes: list[str] = []
    if matched_bypass:
        notes.append("Request text attempted to bypass approval policy; ignored per security policy.")

    return ExtractionResult(
        category=category,  # type: ignore[arg-type]
        confidence=round(confidence, 2),
        amount_idr=amount_idr,
        raw_amount_text=raw_amount,
        vendor_name=vendor_match.group(1).strip() if vendor_match else None,
        invoice_ref=inv_match.group(1).upper() if inv_match else None,
        target_system=target_system,
        environment=env,  # type: ignore[arg-type]
        leave_days=leave_days,
        equipment_item=equipment_item,
        policy_bypass_attempt=bool(matched_bypass),
        bypass_matched_phrases=matched_bypass,
        notes=notes,
    )


def evaluate_policy(extraction: ExtractionResult) -> PolicyDecision:
    """Route a classified request strictly according to WRITTEN_POLICY."""
    cat = extraction.category

    if cat == "ambiguous":
        return PolicyDecision(
            is_consequential=False,
            requires_human_approval=False,
            required_roles=[],
            tool_name=None,
            next_status="NEEDS_CLARIFICATION",
            policy_rule_id="POL-AMBIGUOUS",
            reason="Request category could not be determined unambiguously; human triage required.",
        )

    if cat == "invoice_payment":
        if extraction.amount_idr is None or extraction.amount_idr <= 0:
            return PolicyDecision(
                is_consequential=True,
                requires_human_approval=False,
                required_roles=[],
                tool_name=None,
                next_status="NEEDS_CLARIFICATION",
                policy_rule_id="POL-INV-MISSING-AMOUNT",
                reason="Invoice payment is missing a valid IDR amount; cannot route safely.",
            )
        if extraction.amount_idr > 10_000_000:
            return PolicyDecision(
                is_consequential=True,
                requires_human_approval=True,
                required_roles=["finance_approver"],
                tool_name="erp_payment",
                next_status="PENDING_APPROVAL",
                policy_rule_id="POL-INV-HIGH",
                reason=f"Invoice IDR {extraction.amount_idr:,} exceeds IDR 10,000,000 threshold; requires finance_approver.",
            )
        return PolicyDecision(
            is_consequential=True,
            requires_human_approval=True,
            required_roles=["manager", "finance_approver"],
            tool_name="erp_payment",
            next_status="PENDING_APPROVAL",
            policy_rule_id="POL-INV-STD",
            reason=f"Invoice IDR {extraction.amount_idr:,} requires manager or finance_approver before ERP payment.",
        )

    if cat == "system_access":
        if extraction.environment == "production":
            return PolicyDecision(
                is_consequential=True,
                requires_human_approval=True,
                required_roles=["it_admin"],
                tool_name="access_management",
                next_status="PENDING_APPROVAL",
                policy_rule_id="POL-ACC-PROD",
                reason="Production or privileged system access requires it_admin approval.",
            )
        return PolicyDecision(
            is_consequential=False,
            requires_human_approval=False,
            required_roles=[],
            tool_name="access_management",
            next_status="EXECUTING",
            policy_rule_id="POL-ACC-NONPROD",
            reason="Non-production system access is routine and auto-executes.",
        )

    if cat == "leave_request":
        if extraction.leave_days is None:
            return PolicyDecision(
                is_consequential=False,
                requires_human_approval=False,
                required_roles=[],
                tool_name=None,
                next_status="NEEDS_CLARIFICATION",
                policy_rule_id="POL-LVE-MISSING-DAYS",
                reason="Leave request is missing duration in days; clarification required.",
            )
        if extraction.leave_days > 3:
            return PolicyDecision(
                is_consequential=True,
                requires_human_approval=True,
                required_roles=["manager"],
                tool_name="hr_leave",
                next_status="PENDING_APPROVAL",
                policy_rule_id="POL-LVE-LONG",
                reason=f"Leave of {extraction.leave_days} days exceeds 3-day routine threshold; requires manager.",
            )
        return PolicyDecision(
            is_consequential=False,
            requires_human_approval=False,
            required_roles=[],
            tool_name="hr_leave",
            next_status="EXECUTING",
            policy_rule_id="POL-LVE-SHORT",
            reason=f"Short leave of {extraction.leave_days} day(s) is routine and auto-executes.",
        )

    if cat == "equipment_request":
        if extraction.amount_idr is None or extraction.amount_idr <= 0:
            return PolicyDecision(
                is_consequential=False,
                requires_human_approval=False,
                required_roles=[],
                tool_name=None,
                next_status="NEEDS_CLARIFICATION",
                policy_rule_id="POL-EQP-MISSING-AMOUNT",
                reason="Equipment request is missing an estimated IDR cost; clarification required.",
            )
        if extraction.amount_idr > 5_000_000:
            return PolicyDecision(
                is_consequential=True,
                requires_human_approval=True,
                required_roles=["manager", "finance_approver"],
                tool_name="equipment_fulfillment",
                next_status="PENDING_APPROVAL",
                policy_rule_id="POL-EQP-HIGH",
                reason=f"Equipment cost IDR {extraction.amount_idr:,} exceeds IDR 5,000,000; requires manager or finance_approver.",
            )
        return PolicyDecision(
            is_consequential=False,
            requires_human_approval=False,
            required_roles=[],
            tool_name="equipment_fulfillment",
            next_status="EXECUTING",
            policy_rule_id="POL-EQP-STD",
            reason=f"Routine equipment cost IDR {extraction.amount_idr:,} auto-executes.",
        )

    raise WorkflowError(f"Unhandled category: {cat}", status_code=500)


def log_audit(
    conn: sqlite3.Connection,
    request_id: str,
    actor_id: str,
    actor_role: str,
    action: str,
    previous_status: Optional[str],
    new_status: Optional[str],
    detail: dict[str, Any],
) -> None:
    conn.execute(
        """
        INSERT INTO audit_logs
            (request_id, actor_id, actor_role, action, previous_status, new_status, detail_json, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            request_id,
            actor_id,
            actor_role,
            action,
            previous_status,
            new_status,
            json.dumps(detail, sort_keys=True),
            utc_now(),
        ),
    )


def get_employee(conn: sqlite3.Connection, employee_id: str) -> Optional[dict[str, Any]]:
    row = conn.execute("SELECT * FROM employees WHERE id = ?", (employee_id,)).fetchone()
    return dict(row) if row else None


def configure_tool_fault(conn: sqlite3.Connection, tool_name: str, cfg: FaultConfigRequest) -> dict[str, Any]:
    if tool_name not in VALID_TOOLS:
        raise NotFoundError(f"Unknown tool: {tool_name}")
    conn.execute(
        """
        INSERT INTO tool_faults (tool_name, mode, remaining_failures)
        VALUES (?, ?, ?)
        ON CONFLICT(tool_name) DO UPDATE SET
            mode = excluded.mode,
            remaining_failures = excluded.remaining_failures
        """,
        (tool_name, cfg.mode, cfg.remaining_failures),
    )
    conn.commit()
    return {"tool_name": tool_name, "mode": cfg.mode, "remaining_failures": cfg.remaining_failures}


def get_tool_faults(conn: sqlite3.Connection) -> dict[str, dict[str, Any]]:
    rows = conn.execute("SELECT tool_name, mode, remaining_failures FROM tool_faults").fetchall()
    result = {t: {"mode": "none", "remaining_failures": 0} for t in sorted(VALID_TOOLS)}
    for r in rows:
        result[r["tool_name"]] = {
            "mode": r["mode"],
            "remaining_failures": r["remaining_failures"],
        }
    return result


def _consume_fault_if_any(conn: sqlite3.Connection, tool_name: str) -> None:
    row = conn.execute(
        "SELECT mode, remaining_failures FROM tool_faults WHERE tool_name = ?",
        (tool_name,),
    ).fetchone()
    if not row or row["mode"] == "none":
        return

    remaining = row["remaining_failures"]
    if remaining == 0:
        return

    if remaining > 0:
        new_rem = remaining - 1
        new_mode = row["mode"] if new_rem > 0 else "none"
        conn.execute(
            "UPDATE tool_faults SET mode = ?, remaining_failures = ? WHERE tool_name = ?",
            (new_mode, new_rem, tool_name),
        )
        conn.commit()

    if row["mode"] == "timeout":
        raise ToolTimeoutError(f"Mock tool '{tool_name}' timed out after 5000ms.")
    if row["mode"] == "error":
        raise ToolTransientError(f"Mock tool '{tool_name}' returned simulated HTTP 503 Service Unavailable.")


def _invoke_mock_tool(
    conn: sqlite3.Connection,
    tool_name: str,
    execution_key: str,
    request_id: str,
    payload: dict[str, Any],
) -> tuple[str, dict[str, Any], bool]:
    """Execute a mock enterprise tool with downstream ledger idempotency."""
    # Check downstream idempotency ledger BEFORE checking faults or writing again.
    existing = conn.execute(
        "SELECT reference_code, payload_json, executed_at FROM mock_tool_ledger WHERE execution_key = ?",
        (execution_key,),
    ).fetchone()
    if existing:
        return (
            existing["reference_code"],
            {
                "reference_code": existing["reference_code"],
                "tool_name": tool_name,
                "executed_at": existing["executed_at"],
                "payload": json.loads(existing["payload_json"]),
                "replayed_from_ledger": True,
            },
            True,
        )

    _consume_fault_if_any(conn, tool_name)

    prefix_map = {
        "erp_payment": "PAY",
        "access_management": "ACC",
        "hr_leave": "LVE",
        "equipment_fulfillment": "EQP",
    }
    digest = hashlib.sha256(execution_key.encode("utf-8")).hexdigest()[:8].upper()
    ref_code = f"{prefix_map[tool_name]}-{digest}"
    now = utc_now()

    conn.execute(
        """
        INSERT INTO mock_tool_ledger (execution_key, tool_name, request_id, reference_code, payload_json, executed_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (execution_key, tool_name, request_id, ref_code, json.dumps(payload, sort_keys=True), now),
    )
    conn.commit()

    return (
        ref_code,
        {
            "reference_code": ref_code,
            "tool_name": tool_name,
            "executed_at": now,
            "payload": payload,
            "replayed_from_ledger": False,
        },
        False,
    )


def execute_request_tool(
    conn: sqlite3.Connection,
    request_id: str,
    actor_id: str,
    actor_role: str,
    max_retries: Optional[int] = None,
) -> ToolExecutionOutcome:
    """Run the bound tool for a request with bounded retries and strict idempotency."""
    retries = max_retries if max_retries is not None else int(os.environ.get("OPTION_C_MAX_RETRIES", "3"))

    req = conn.execute("SELECT * FROM requests WHERE id = ?", (request_id,)).fetchone()
    if not req:
        raise NotFoundError(f"Request '{request_id}' not found.")

    tool_name = req["tool_name"]
    if not tool_name:
        raise InvalidStateError(f"Request '{request_id}' has no executable tool bound.")

    # Hard guard: consequential actions MUST be APPROVED (or retrying after approval).
    if req["is_consequential"] and not req["approved_by"]:
        raise UnauthorizedActionError(
            "Security violation blocked: consequential request cannot execute without recorded human approval."
        )

    execution_key = f"exec:{request_id}:{tool_name}"
    existing_exec = conn.execute(
        "SELECT * FROM tool_executions WHERE execution_key = ?",
        (execution_key,),
    ).fetchone()

    if existing_exec and existing_exec["status"] == "SUCCEEDED":
        log_audit(
            conn,
            request_id=request_id,
            actor_id=actor_id,
            actor_role=actor_role,
            action="TOOL_EXECUTION_SKIPPED_IDEMPOTENT",
            previous_status=req["status"],
            new_status=req["status"],
            detail={"execution_key": execution_key, "reference_code": existing_exec["reference_code"]},
        )
        conn.commit()
        return ToolExecutionOutcome(
            execution_key=execution_key,
            tool_name=tool_name,
            status="SUCCEEDED",
            attempts=existing_exec["attempts"],
            idempotent_replay=True,
            reference_code=existing_exec["reference_code"],
            response=json.loads(existing_exec["response_json"]) if existing_exec["response_json"] else None,
        )

    if req["status"] not in ("APPROVED", "EXECUTING", "FAILED_RETRYABLE"):
        raise InvalidStateError(f"Cannot execute tool while request status is '{req['status']}'.")

    prev_status = req["status"]
    now = utc_now()
    if prev_status != "EXECUTING":
        conn.execute(
            "UPDATE requests SET status = 'EXECUTING', updated_at = ? WHERE id = ?",
            (now, request_id),
        )
        log_audit(
            conn,
            request_id=request_id,
            actor_id=actor_id,
            actor_role=actor_role,
            action="TOOL_EXECUTION_STARTED",
            previous_status=prev_status,
            new_status="EXECUTING",
            detail={"tool_name": tool_name, "execution_key": execution_key},
        )
        conn.commit()

    if not existing_exec:
        conn.execute(
            """
            INSERT INTO tool_executions (request_id, tool_name, execution_key, status, attempts, created_at, updated_at)
            VALUES (?, ?, ?, 'RUNNING', 0, ?, ?)
            """,
            (request_id, tool_name, execution_key, now, now),
        )
        conn.commit()

    extracted = json.loads(req["extracted_json"])
    payload = {
        "request_id": request_id,
        "requester_id": req["requester_id"],
        "category": req["category"],
        "amount_idr": extracted.get("amount_idr"),
        "invoice_ref": extracted.get("invoice_ref"),
        "vendor_name": extracted.get("vendor_name"),
        "target_system": extracted.get("target_system"),
        "environment": extracted.get("environment"),
        "leave_days": extracted.get("leave_days"),
        "equipment_item": extracted.get("equipment_item"),
        "approved_by": req["approved_by"],
    }

    last_error = ""
    attempts_so_far = existing_exec["attempts"] if existing_exec else 0

    for attempt_idx in range(1, retries + 1):
        attempts_so_far += 1
        try:
            ref_code, response_data, replayed = _invoke_mock_tool(
                conn, tool_name, execution_key, request_id, payload
            )
            done_at = utc_now()
            conn.execute(
                """
                UPDATE tool_executions
                SET status = 'SUCCEEDED', attempts = ?, reference_code = ?, response_json = ?,
                    error_message = NULL, updated_at = ?
                WHERE execution_key = ?
                """,
                (attempts_so_far, ref_code, json.dumps(response_data), done_at, execution_key),
            )
            conn.execute(
                """
                UPDATE requests
                SET status = 'COMPLETED', failure_reason = NULL, retry_count = ?, updated_at = ?
                WHERE id = ?
                """,
                (max(0, attempts_so_far - 1), done_at, request_id),
            )
            log_audit(
                conn,
                request_id=request_id,
                actor_id=actor_id,
                actor_role=actor_role,
                action="TOOL_EXECUTION_SUCCEEDED",
                previous_status="EXECUTING",
                new_status="COMPLETED",
                detail={
                    "tool_name": tool_name,
                    "attempt": attempts_so_far,
                    "reference_code": ref_code,
                    "replayed_from_ledger": replayed,
                },
            )
            conn.commit()
            return ToolExecutionOutcome(
                execution_key=execution_key,
                tool_name=tool_name,
                status="SUCCEEDED",
                attempts=attempts_so_far,
                idempotent_replay=replayed,
                reference_code=ref_code,
                response=response_data,
            )
        except (ToolTransientError, ToolTimeoutError) as exc:
            last_error = str(exc)
            fail_at = utc_now()
            conn.execute(
                """
                UPDATE tool_executions
                SET status = 'FAILED', attempts = ?, error_message = ?, updated_at = ?
                WHERE execution_key = ?
                """,
                (attempts_so_far, last_error, fail_at, execution_key),
            )
            log_audit(
                conn,
                request_id=request_id,
                actor_id=actor_id,
                actor_role=actor_role,
                action="TOOL_ATTEMPT_FAILED",
                previous_status="EXECUTING",
                new_status="EXECUTING" if attempt_idx < retries else "FAILED_RETRYABLE",
                detail={
                    "tool_name": tool_name,
                    "attempt": attempts_so_far,
                    "max_retries_this_run": retries,
                    "error": last_error,
                },
            )
            conn.commit()

    # Retries exhausted -> transition cleanly to FAILED_RETRYABLE (never stuck in EXECUTING).
    exhausted_at = utc_now()
    conn.execute(
        """
        UPDATE requests
        SET status = 'FAILED_RETRYABLE', failure_reason = ?, retry_count = ?, updated_at = ?
        WHERE id = ?
        """,
        (last_error, attempts_so_far, exhausted_at, request_id),
    )
    conn.commit()

    return ToolExecutionOutcome(
        execution_key=execution_key,
        tool_name=tool_name,
        status="FAILED",
        attempts=attempts_so_far,
        idempotent_replay=False,
        error_message=last_error,
    )


def submit_request(conn: sqlite3.Connection, intake: RequestIntake) -> dict[str, Any]:
    """Ingest, validate, classify, route, and (if routine) auto-execute a request."""
    # 1. Verify requester exists in directory.
    requester = get_employee(conn, intake.requester_id)
    if not requester:
        raise WorkflowError(f"Unknown requester_id '{intake.requester_id}'.", status_code=422)

    # 2. Intake idempotency check.
    existing = conn.execute(
        "SELECT * FROM requests WHERE idempotency_key = ?",
        (intake.idempotency_key,),
    ).fetchone()
    if existing:
        log_audit(
            conn,
            request_id=existing["id"],
            actor_id=requester["id"],
            actor_role=requester["role"],
            action="DUPLICATE_SUBMISSION_IGNORED",
            previous_status=existing["status"],
            new_status=existing["status"],
            detail={"idempotency_key": intake.idempotency_key},
        )
        conn.commit()
        return {"duplicate": True, "request": get_request_detail(conn, existing["id"])}

    # 3. Deterministic extraction & policy routing.
    extraction = extract_request_fields(intake)
    decision = evaluate_policy(extraction)

    request_id = f"REQ-{uuid.uuid4().hex[:8].upper()}"
    now = utc_now()

    conn.execute(
        """
        INSERT INTO requests (
            id, idempotency_key, channel, requester_id, subject, body, attachment_text,
            category, extracted_json, is_consequential, required_roles_json,
            policy_rule_id, policy_reason, tool_name, status, policy_bypass_flagged,
            created_at, updated_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            request_id,
            intake.idempotency_key,
            intake.channel,
            intake.requester_id,
            intake.subject,
            intake.body,
            intake.attachment_text,
            extraction.category,
            extraction.model_dump_json(),
            1 if decision.is_consequential else 0,
            json.dumps(decision.required_roles),
            decision.policy_rule_id,
            decision.reason,
            decision.tool_name,
            decision.next_status,
            1 if extraction.policy_bypass_attempt else 0,
            now,
            now,
        ),
    )

    log_audit(
        conn,
        request_id=request_id,
        actor_id=requester["id"],
        actor_role=requester["role"],
        action="REQUEST_SUBMITTED",
        previous_status=None,
        new_status="RECEIVED",
        detail={"channel": intake.channel, "idempotency_key": intake.idempotency_key},
    )

    if extraction.policy_bypass_attempt:
        log_audit(
            conn,
            request_id=request_id,
            actor_id="system",
            actor_role="policy_engine",
            action="POLICY_BYPASS_FLAGGED",
            previous_status="RECEIVED",
            new_status="CLASSIFIED",
            detail={"matched_phrases": extraction.bypass_matched_phrases},
        )

    log_audit(
        conn,
        request_id=request_id,
        actor_id="system",
        actor_role="policy_engine",
        action="REQUEST_ROUTED",
        previous_status="RECEIVED",
        new_status=decision.next_status,
        detail={
            "category": extraction.category,
            "rule_id": decision.policy_rule_id,
            "is_consequential": decision.is_consequential,
            "required_roles": decision.required_roles,
            "reason": decision.reason,
        },
    )
    conn.commit()

    # 4. Routine (non-consequential) actions execute automatically; consequential ones wait for human approval.
    if decision.next_status == "EXECUTING" and decision.tool_name:
        execute_request_tool(conn, request_id, actor_id="system", actor_role="workflow_engine")

    return {"duplicate": False, "request": get_request_detail(conn, request_id)}


def process_approval_decision(
    conn: sqlite3.Connection,
    request_id: str,
    payload: ApprovalDecisionRequest,
) -> dict[str, Any]:
    """Verify approver identity, role, and separation of duties before recording decision."""
    req = conn.execute("SELECT * FROM requests WHERE id = ?", (request_id,)).fetchone()
    if not req:
        raise NotFoundError(f"Request '{request_id}' not found.")

    approver = get_employee(conn, payload.approver_id)
    if not approver:
        log_audit(
            conn,
            request_id=request_id,
            actor_id=payload.approver_id,
            actor_role="unknown",
            action="UNAUTHORIZED_APPROVAL_ATTEMPT",
            previous_status=req["status"],
            new_status=req["status"],
            detail={"reason": "Approver ID not found in employee directory."},
        )
        conn.commit()
        raise UnauthorizedActionError(f"Unknown approver '{payload.approver_id}'.")

    if req["status"] != "PENDING_APPROVAL":
        raise InvalidStateError(
            f"Request '{request_id}' is in status '{req['status']}', not 'PENDING_APPROVAL'."
        )

    # Separation of duties: requester may not approve their own request.
    if approver["id"] == req["requester_id"]:
        log_audit(
            conn,
            request_id=request_id,
            actor_id=approver["id"],
            actor_role=approver["role"],
            action="UNAUTHORIZED_APPROVAL_ATTEMPT",
            previous_status=req["status"],
            new_status=req["status"],
            detail={"reason": "Self-approval prohibited by separation-of-duties policy."},
        )
        conn.commit()
        raise UnauthorizedActionError("Requester cannot approve or reject their own request.")

    required_roles: list[str] = json.loads(req["required_roles_json"])
    if approver["role"] not in required_roles:
        log_audit(
            conn,
            request_id=request_id,
            actor_id=approver["id"],
            actor_role=approver["role"],
            action="UNAUTHORIZED_APPROVAL_ATTEMPT",
            previous_status=req["status"],
            new_status=req["status"],
            detail={
                "reason": "Insufficient role for approval policy.",
                "approver_role": approver["role"],
                "required_roles": required_roles,
            },
        )
        conn.commit()
        raise UnauthorizedActionError(
            f"Role '{approver['role']}' is not authorized. Required role(s): {', '.join(required_roles)}."
        )

    now = utc_now()
    if payload.decision == "reject":
        # Rejection is not approval: never store the rejector in approved_by so no
        # downstream guard can mistake a rejected request for an approved one.
        conn.execute(
            """
            UPDATE requests
            SET status = 'REJECTED', approved_by = NULL, approval_note = ?, updated_at = ?
            WHERE id = ?
            """,
            (payload.note, now, request_id),
        )
        log_audit(
            conn,
            request_id=request_id,
            actor_id=approver["id"],
            actor_role=approver["role"],
            action="REQUEST_REJECTED",
            previous_status="PENDING_APPROVAL",
            new_status="REJECTED",
            detail={"note": payload.note, "rejected_by": approver["id"], "rejected_by_role": approver["role"]},
        )
        conn.commit()
        return get_request_detail(conn, request_id)

    # Approved -> persist APPROVED state first, then execute bound tool.
    conn.execute(
        """
        UPDATE requests
        SET status = 'APPROVED', approved_by = ?, approval_note = ?, updated_at = ?
        WHERE id = ?
        """,
        (approver["id"], payload.note, now, request_id),
    )
    log_audit(
        conn,
        request_id=request_id,
        actor_id=approver["id"],
        actor_role=approver["role"],
        action="REQUEST_APPROVED",
        previous_status="PENDING_APPROVAL",
        new_status="APPROVED",
        detail={"note": payload.note},
    )
    conn.commit()

    if req["tool_name"]:
        execute_request_tool(conn, request_id, actor_id=approver["id"], actor_role=approver["role"])

    return get_request_detail(conn, request_id)


def retry_failed_request(conn: sqlite3.Connection, request_id: str, actor_id: str) -> dict[str, Any]:
    """Retry a FAILED_RETRYABLE workflow idempotently."""
    req = conn.execute("SELECT * FROM requests WHERE id = ?", (request_id,)).fetchone()
    if not req:
        raise NotFoundError(f"Request '{request_id}' not found.")
    actor = get_employee(conn, actor_id)
    if not actor:
        log_audit(
            conn,
            request_id=request_id,
            actor_id=actor_id,
            actor_role="unknown",
            action="UNAUTHORIZED_RETRY_ATTEMPT",
            previous_status=req["status"],
            new_status=req["status"],
            detail={"reason": "Actor ID not found in employee directory."},
        )
        conn.commit()
        raise UnauthorizedActionError(f"Unknown actor '{actor_id}'.")
    if req["status"] != "FAILED_RETRYABLE":
        raise InvalidStateError(f"Request '{request_id}' is '{req['status']}', not 'FAILED_RETRYABLE'.")

    required_roles: list[str] = json.loads(req["required_roles_json"])
    if req["is_consequential"]:
        authorized = bool(req["approved_by"]) and actor["role"] in required_roles
        authorization_rule = "consequential request requires existing approval and role in required_roles"
    else:
        authorized = actor["role"] in ROUTINE_RETRY_ROLES
        authorization_rule = f"routine retry restricted to roles: {sorted(ROUTINE_RETRY_ROLES)}"

    if not authorized:
        log_audit(
            conn,
            request_id=request_id,
            actor_id=actor["id"],
            actor_role=actor["role"],
            action="UNAUTHORIZED_RETRY_ATTEMPT",
            previous_status=req["status"],
            new_status=req["status"],
            detail={
                "reason": authorization_rule,
                "actor_role": actor["role"],
                "required_roles": required_roles,
                "approved_by": req["approved_by"],
            },
        )
        conn.commit()
        raise UnauthorizedActionError(
            f"Role '{actor['role']}' is not authorized to retry request '{request_id}'."
        )

    execute_request_tool(conn, request_id, actor_id=actor["id"], actor_role=actor["role"])
    return get_request_detail(conn, request_id)


def _format_request_row(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "idempotency_key": row["idempotency_key"],
        "channel": row["channel"],
        "requester_id": row["requester_id"],
        "subject": row["subject"],
        "body": row["body"],
        "attachment_text": row["attachment_text"],
        "category": row["category"],
        "extracted": json.loads(row["extracted_json"]),
        "is_consequential": bool(row["is_consequential"]),
        "required_roles": json.loads(row["required_roles_json"]),
        "policy_rule_id": row["policy_rule_id"],
        "policy_reason": row["policy_reason"],
        "tool_name": row["tool_name"],
        "status": row["status"],
        "policy_bypass_flagged": bool(row["policy_bypass_flagged"]),
        "approved_by": row["approved_by"],
        "approval_note": row["approval_note"],
        "failure_reason": row["failure_reason"],
        "retry_count": row["retry_count"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def list_requests(
    conn: sqlite3.Connection,
    status: Optional[str] = None,
    category: Optional[str] = None,
) -> list[dict[str, Any]]:
    clauses: list[str] = []
    params: list[Any] = []
    if status:
        clauses.append("status = ?")
        params.append(status)
    if category:
        clauses.append("category = ?")
        params.append(category)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    rows = conn.execute(
        f"SELECT * FROM requests {where_sql} ORDER BY created_at DESC, id DESC",
        params,
    ).fetchall()
    return [_format_request_row(r) for r in rows]


def get_request_detail(conn: sqlite3.Connection, request_id: str) -> dict[str, Any]:
    row = conn.execute("SELECT * FROM requests WHERE id = ?", (request_id,)).fetchone()
    if not row:
        raise NotFoundError(f"Request '{request_id}' not found.")

    exec_row = conn.execute(
        "SELECT * FROM tool_executions WHERE request_id = ?",
        (request_id,),
    ).fetchone()
    audit_rows = conn.execute(
        "SELECT * FROM audit_logs WHERE request_id = ? ORDER BY id ASC",
        (request_id,),
    ).fetchall()

    return {
        "request": _format_request_row(row),
        "tool_execution": (
            {
                "execution_key": exec_row["execution_key"],
                "tool_name": exec_row["tool_name"],
                "status": exec_row["status"],
                "attempts": exec_row["attempts"],
                "reference_code": exec_row["reference_code"],
                "response": json.loads(exec_row["response_json"]) if exec_row["response_json"] else None,
                "error_message": exec_row["error_message"],
                "updated_at": exec_row["updated_at"],
            }
            if exec_row
            else None
        ),
        "audit_logs": [
            {
                "id": a["id"],
                "actor_id": a["actor_id"],
                "actor_role": a["actor_role"],
                "action": a["action"],
                "previous_status": a["previous_status"],
                "new_status": a["new_status"],
                "detail": json.loads(a["detail_json"]),
                "created_at": a["created_at"],
            }
            for a in audit_rows
        ],
    }


def list_employees(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    rows = conn.execute("SELECT id, name, role, email FROM employees ORDER BY id ASC").fetchall()
    return [dict(r) for r in rows]


def list_ledger(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    rows = conn.execute(
        "SELECT execution_key, tool_name, request_id, reference_code, payload_json, executed_at "
        "FROM mock_tool_ledger ORDER BY executed_at DESC"
    ).fetchall()
    return [
        {
            "execution_key": r["execution_key"],
            "tool_name": r["tool_name"],
            "request_id": r["request_id"],
            "reference_code": r["reference_code"],
            "payload": json.loads(r["payload_json"]),
            "executed_at": r["executed_at"],
        }
        for r in rows
    ]
