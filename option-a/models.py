"""Pydantic v2 schemas for Option A: Fraud & Risk Intelligence.

Provides strict input/output contracts for point-in-time feature vectors,
rule-based scores with reason codes, alternative anomaly scores, queue items,
customer investigation details, and quarantine inspection.
"""
from __future__ import annotations

from typing import Any, Literal, Optional
from pydantic import BaseModel, Field


ScoringMethod = Literal["rule", "anomaly"]


class PointInTimeFeatures(BaseModel):
    """Documented point-in-time behavioral features computed strictly <= as_of."""

    account_age_days: float = Field(..., ge=0.0)
    max_accounts_on_shared_device: int = Field(..., ge=0)
    failed_logins_24h: int = Field(..., ge=0)
    rapid_small_topups_24h: int = Field(..., ge=0)
    new_device_then_high_purchase_48h: int = Field(..., ge=0, le=1)
    failed_login_before_high_purchase_48h: int = Field(..., ge=0, le=1)
    tx_velocity_7d_ratio: float = Field(..., ge=0.0)


class ReasonContribution(BaseModel):
    code: str
    points: int
    explanation: str


class CustomerRiskSummary(BaseModel):
    customer_id: str
    full_name: str
    kyc_tier: str
    as_of: str
    rule_score: float = Field(..., ge=0.0, le=100.0)
    rule_rank: int = Field(..., ge=1)
    rule_method_version: str
    anomaly_score: float = Field(..., ge=0.0, le=100.0)
    anomaly_rank: int = Field(..., ge=1)
    anomaly_method_version: str
    primary_score: float = Field(..., ge=0.0, le=100.0)
    primary_rank: int = Field(..., ge=1)
    reason_codes: list[str]
    reasons: list[ReasonContribution]
    features: PointInTimeFeatures
    # Retrospective context ONLY — never used in scoring!
    legacy_blocked_context: bool
    reviewed_outcome_context: Optional[str] = None
    reviewed_at_context: Optional[str] = None


class MethodComparison(BaseModel):
    as_of: str
    active_customers_scored: int
    top_k: int
    top_k_overlap_count: int
    top_k_overlap_pct: float
    spearman_rank_correlation: float
    rule_only_top_k: list[str]
    anomaly_only_top_k: list[str]


class QueueResponse(BaseModel):
    as_of: str
    method: ScoringMethod
    method_version: str
    limit: int
    total_scored: int
    queue: list[CustomerRiskSummary]
    comparison: MethodComparison
    honest_claim_statement: str


class IngestSummary(BaseModel):
    customers_loaded: int
    devices_loaded: int
    login_events_loaded: int
    transactions_loaded: int
    reviewed_outcomes_loaded: int
    duplicates_skipped: int
    records_quarantined: int
    quarantine_by_reason: dict[str, int]
    raw_dir: str
    db_path: str


class QuarantineRecord(BaseModel):
    id: int
    source_table: str
    reason: str
    raw_payload: dict[str, Any]
    ingested_at: str
