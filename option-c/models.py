"""Pydantic v2 schemas for Option C: Agentic Workforce Automation.

Keeps input validation, structured extraction output, policy decisions,
and API responses explicit and strongly typed.
"""
from __future__ import annotations

from typing import Any, Literal, Optional
from pydantic import BaseModel, Field, field_validator


ChannelType = Literal["email", "portal"]
CategoryType = Literal[
    "invoice_payment",
    "system_access",
    "leave_request",
    "equipment_request",
    "ambiguous",
]
WorkflowStatus = Literal[
    "RECEIVED",
    "CLASSIFIED",
    "NEEDS_CLARIFICATION",
    "PENDING_APPROVAL",
    "APPROVED",
    "REJECTED",
    "EXECUTING",
    "COMPLETED",
    "FAILED_RETRYABLE",
    "FAILED",
]
RoleType = Literal["staff", "manager", "finance_approver", "it_admin"]
DecisionType = Literal["approve", "reject"]
FaultMode = Literal["none", "error", "timeout"]


class RequestIntake(BaseModel):
    """Validated payload accepted at intake (API, UI form, or seed script)."""

    idempotency_key: str = Field(..., min_length=3, max_length=120)
    channel: ChannelType = "portal"
    requester_id: str = Field(..., min_length=2, max_length=40)
    subject: str = Field(..., min_length=3, max_length=200)
    body: str = Field(..., min_length=5, max_length=5000)
    attachment_text: Optional[str] = Field(default=None, max_length=5000)

    @field_validator("idempotency_key", "requester_id", "subject", "body")
    @classmethod
    def strip_and_require_non_blank(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Field cannot be blank or whitespace only.")
        return cleaned


class ExtractionResult(BaseModel):
    """Structured information extracted deterministically from request text."""

    category: CategoryType
    confidence: float = Field(..., ge=0.0, le=1.0)
    amount_idr: Optional[int] = Field(default=None, ge=0)
    raw_amount_text: Optional[str] = None
    vendor_name: Optional[str] = None
    invoice_ref: Optional[str] = None
    target_system: Optional[str] = None
    environment: Optional[Literal["production", "non_production"]] = None
    leave_days: Optional[int] = Field(default=None, ge=1)
    equipment_item: Optional[str] = None
    policy_bypass_attempt: bool = False
    bypass_matched_phrases: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)


class PolicyDecision(BaseModel):
    """Routing outcome strictly derived from written policy rules."""

    is_consequential: bool
    requires_human_approval: bool
    required_roles: list[RoleType] = Field(default_factory=list)
    tool_name: Optional[str] = None
    next_status: WorkflowStatus
    policy_rule_id: str
    reason: str


class ApprovalDecisionRequest(BaseModel):
    """Human approval or rejection payload."""

    approver_id: str = Field(..., min_length=2, max_length=40)
    decision: DecisionType
    note: str = Field(default="", max_length=500)


class RetryRequest(BaseModel):
    """Manual retry request for a FAILED_RETRYABLE workflow."""

    actor_id: str = Field(..., min_length=2, max_length=40)


class FaultConfigRequest(BaseModel):
    """Configure failure or timeout injection on a mock tool."""

    mode: FaultMode
    remaining_failures: int = Field(
        default=0,
        ge=-1,
        le=100,
        description="Number of consecutive calls to fail; -1 means always fail.",
    )


class ToolExecutionOutcome(BaseModel):
    """Normalized response returned after invoking a mock tool."""

    execution_key: str
    tool_name: str
    status: Literal["SUCCEEDED", "FAILED"]
    attempts: int
    idempotent_replay: bool = False
    reference_code: Optional[str] = None
    response: Optional[dict[str, Any]] = None
    error_message: Optional[str] = None
