"""Pydantic v2 schemas for Option D: Data Governance & Privacy Intelligence.

Enforces strict data-minimization contracts: no model accepts or emits raw
sensitive sample values from profiled data sources.
"""
from __future__ import annotations

from typing import Literal, Optional
from pydantic import BaseModel, Field, field_validator


SourceType = Literal["crm", "hr", "orders", "logs", "other"]
AccessScope = Literal["all_staff", "engineering", "finance", "restricted_hr", "dpo_only"]
SensitivityLevel = Literal["public", "internal", "confidential", "restricted"]
ReviewStatus = Literal["open", "confirmed", "false_positive", "assigned", "remediated"]
ReviewAction = Literal["confirm", "false_positive", "assign", "remediate"]


class DataSourceCreate(BaseModel):
    """Register a synthetic CSV data source; owner/description may legitimately be missing."""

    source_code: str = Field(..., min_length=2, max_length=60)
    name: str = Field(..., min_length=2, max_length=150)
    source_type: SourceType = "other"
    file_path: str = Field(..., min_length=3, max_length=500)
    access_scope: AccessScope
    owner: Optional[str] = Field(default=None, max_length=120)
    description: Optional[str] = Field(default=None, max_length=500)

    @field_validator("source_code", "name", "file_path")
    @classmethod
    def require_non_blank(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Field cannot be blank.")
        return cleaned

    @field_validator("owner", "description")
    @classmethod
    def normalize_optional_blank(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned if cleaned else None


class FindingReviewRequest(BaseModel):
    """Human DPO/analyst review and remediation action on a persisted finding."""

    reviewer_id: str = Field(..., min_length=2, max_length=60)
    action: ReviewAction
    assigned_to: Optional[str] = Field(default=None, max_length=120)
    remediation_action: Optional[str] = Field(default=None, max_length=250)
    note: str = Field(default="", max_length=500)

    @field_validator("reviewer_id")
    @classmethod
    def require_reviewer(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("reviewer_id cannot be blank.")
        return cleaned
