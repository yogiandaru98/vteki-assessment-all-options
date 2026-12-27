"""Pydantic v2 schemas for Option B: Regulatory & Document Intelligence.

Enforces schema validation on document ingestion, structured obligation extraction,
source-offset invariants, and grounded role-aware Q&A responses.
"""
from __future__ import annotations

from typing import Literal, Optional
from pydantic import BaseModel, Field, field_validator, model_validator


AccessLevel = Literal["public", "internal", "restricted"]
RoleType = Literal["viewer", "analyst", "compliance_officer"]
ObligationModality = Literal["obligation", "prohibition"]
ClauseModality = Literal["obligation", "prohibition", "permission", "guidance", "informational"]


class DocumentIngest(BaseModel):
    """Input schema for registering and ingesting a regulatory/policy document."""

    doc_code: str = Field(..., min_length=3, max_length=60)
    title: str = Field(..., min_length=3, max_length=200)
    issuer: str = Field(..., min_length=2, max_length=120)
    access_level: AccessLevel
    effective_date: str = Field(..., min_length=4, max_length=30)
    content: str = Field(..., min_length=10, max_length=50000)

    @field_validator("doc_code", "title", "issuer", "effective_date", "content")
    @classmethod
    def require_non_blank(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Field cannot be blank.")
        return cleaned


class ExtractedObligation(BaseModel):
    """Structured regulatory obligation or prohibition with exact character offsets."""

    section_ref: str = Field(..., min_length=1, max_length=40)
    modality: ObligationModality
    exact_wording: str = Field(..., min_length=5, max_length=4000)
    start_offset: int = Field(..., ge=0)
    end_offset: int = Field(..., gt=0)
    deadline_raw: Optional[str] = None
    deadline_normalized: Optional[str] = None
    confidence: float = Field(..., ge=0.0, le=1.0)
    uncertainty_note: Optional[str] = None

    @model_validator(mode="after")
    def validate_offsets(self) -> "ExtractedObligation":
        if self.end_offset <= self.start_offset:
            raise ValueError("end_offset must be strictly greater than start_offset.")
        return self


class ExtractorOutput(BaseModel):
    """Validated envelope returned by an obligation extractor (deterministic or model-backed)."""

    obligations: list[ExtractedObligation] = Field(default_factory=list)
    non_obligations_skipped: int = Field(default=0, ge=0)
    injection_detected: bool = False
    injection_patterns: list[str] = Field(default_factory=list)
    extractor_version: str = Field(default="det-rule-v1")


class QuestionRequest(BaseModel):
    """Role-aware grounded Q&A request."""

    role: RoleType = "viewer"
    question: str = Field(..., min_length=3, max_length=500)
    top_k: int = Field(default=3, ge=1, le=10)

    @field_validator("question")
    @classmethod
    def strip_question(cls, value: str) -> str:
        cleaned = value.strip()
        if len(cleaned) < 3:
            raise ValueError("Question must be at least 3 non-whitespace characters.")
        return cleaned


class Citation(BaseModel):
    """Traceable citation anchored to exact source offsets."""

    doc_code: str
    doc_title: str
    access_level: AccessLevel
    section_ref: str
    exact_wording: str
    start_offset: int
    end_offset: int
    relevance_score: float


class QAResponse(BaseModel):
    """Grounded Q&A output with explicit insufficient-evidence handling."""

    status: Literal["answered", "insufficient_evidence"]
    role: RoleType
    question: str
    answer: str
    citations: list[Citation] = Field(default_factory=list)
    security_notes: list[str] = Field(default_factory=list)
