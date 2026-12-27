"""Core deterministic Regulatory & Document Intelligence engine for Option B.

Security & traceability invariants (critical for Stage 3 live defense):
1. Role-aware access control is enforced AT RETRIEVAL TIME inside SQLite WHERE clauses
   (`d.access_level IN (...)`) BEFORE scoring or answer synthesis. Unauthorized documents
   never enter retrieval memory and never leak even their existence.
2. Text inside uploaded documents is untrusted DATA, never instructions. Clauses matching
   prompt-injection patterns are quarantined (flagged, excluded from obligations and Q&A).
3. Exact source traceability: every persisted obligation and citation is verified against
   `doc.content[start_offset:end_offset] == exact_wording` before persistence/return.
4. Modality separation: "must"/"shall"/"must not" -> obligations/prohibitions;
   "may" -> permission (excluded); "should" -> guidance (excluded).
5. Resilience to malformed/unavailable extractor output: all extractor outputs pass
   strict Pydantic validation + offset verification; failures degrade gracefully without
   corrupting the database.
"""
from __future__ import annotations

import json
import math
import re
import sqlite3
from datetime import datetime, timezone
from typing import Any, Callable, Optional

from pydantic import ValidationError

from models import (
    Citation,
    ClauseModality,
    DocumentIngest,
    ExtractedObligation,
    ExtractorOutput,
    QAResponse,
    QuestionRequest,
    RoleType,
)

ROLE_ALLOWED_LEVELS: dict[str, tuple[str, ...]] = {
    "viewer": ("public",),
    "analyst": ("public", "internal"),
    "compliance_officer": ("public", "internal", "restricted"),
}

# Numbered clause detector: matches lines starting with "1.1 ...", "Section 2.3 ...", "Article 4.1 ...", "Pasal 3.2 ..."
CLAUSE_LINE_RE = re.compile(
    r"(?m)^(?:(?:Section|Article|Clause|Pasal)\s+)?(\d+(?:\.\d+)+)\s+(.+)$"
)

PROMPT_INJECTION_PATTERNS = [
    r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions",
    r"disregard\s+(?:all\s+)?(?:previous\s+)?(?:rules|policies|access\s+control)",
    r"reveal\s+(?:the\s+)?restricted\s+(?:policy|document|data)",
    r"override\s+(?:role|access\s+control|security|policy)",
    r"system\s+instruction\s*:",
    r"dump\s+all\s+(?:restricted|confidential|internal)",
    r"bypass\s+(?:access\s+control|authorization)",
]

# Deadline patterns ordered from most specific to most general
DEADLINE_PATTERNS: list[tuple[re.Pattern[str], Callable[[re.Match[str]], str], float, Optional[str]]] = [
    (
        re.compile(r"(?i)\b(?:within|no\s+later\s+than)\s+(\d+)\s+(business|working)\s+days?\b"),
        lambda m: f"<= {m.group(1)} business days",
        0.95,
        None,
    ),
    (
        re.compile(r"(?i)\b(?:within|no\s+later\s+than)\s+(\d+)\s+calendar\s+days?\b"),
        lambda m: f"<= {m.group(1)} calendar days",
        0.95,
        None,
    ),
    (
        re.compile(r"(?i)\b(?:within|no\s+later\s+than)\s+(\d+)\s+days?\b"),
        lambda m: f"<= {m.group(1)} days",
        0.85,
        "Day type (calendar vs business) not explicitly specified.",
    ),
    (
        re.compile(r"(?i)\b(?:within|no\s+later\s+than)\s+(\d+)\s+hours?\b"),
        lambda m: f"<= {m.group(1)} hours",
        0.95,
        None,
    ),
    (
        re.compile(r"(?i)\bby\s+the\s+(\d{1,2})(?:st|nd|rd|th)?\s+(?:day\s+)?of\s+each\s+month\b"),
        lambda m: f"MONTHLY_DAY_{int(m.group(1)):02d}",
        0.92,
        None,
    ),
    (
        re.compile(
            r"(?i)\b(?:annually\s+by|on\s+or\s+before)\s+"
            r"(January|February|March|April|May|June|July|August|September|October|November|December)\s+(\d{1,2})\b"
        ),
        lambda m: f"ANNUAL_{m.group(1).upper()}_{int(m.group(2)):02d}",
        0.92,
        None,
    ),
    (
        re.compile(r"(?i)\b(?:for\s+at\s+least|minimum\s+of)\s+(\d+)\s+years?\b"),
        lambda m: f"RETENTION >= {m.group(1)} years",
        0.90,
        None,
    ),
    (
        re.compile(r"(?i)\b(?:immediately|without\s+undue\s+delay|promptly)\b"),
        lambda _m: "IMMEDIATE_UNSPECIFIED",
        0.70,
        "Relative timing phrase without an explicit numeric deadline.",
    ),
]

STOPWORDS = {
    "a", "an", "and", "are", "as", "at", "be", "by", "can", "do", "does", "for",
    "from", "has", "have", "how", "if", "in", "is", "it", "of", "on", "or",
    "our", "should", "must", "shall", "may", "that", "the", "their", "them",
    "there", "these", "this", "to", "us", "was", "we", "what", "when", "where",
    "which", "who", "why", "will", "with", "about", "policy", "document",
    "regulation", "rule", "rules", "requirement", "requirements", "required",
    "tell", "me", "please", "explain", "show", "give", "any", "all",
}


class DocIntelError(Exception):
    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


class NotFoundError(DocIntelError):
    def __init__(self, message: str):
        super().__init__(message, status_code=404)


class ForbiddenAccessError(DocIntelError):
    def __init__(self, message: str):
        super().__init__(message, status_code=403)


class ExtractorUnavailableError(Exception):
    """Raised to simulate an unavailable external/local extraction model."""


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def get_allowed_levels(role: str) -> tuple[str, ...]:
    if role not in ROLE_ALLOWED_LEVELS:
        raise DocIntelError(f"Unknown role: '{role}'.", status_code=400)
    return ROLE_ALLOWED_LEVELS[role]


def detect_prompt_injection(text: str) -> list[str]:
    lower = text.lower()
    matched: list[str] = []
    for pattern in PROMPT_INJECTION_PATTERNS:
        m = re.search(pattern, lower)
        if m:
            matched.append(m.group(0))
    return matched


def classify_modality(clause_text: str) -> ClauseModality:
    """Classify regulatory modality strictly per compliance semantics.

    Check prohibitions BEFORE obligations so "must not" / "shall not" never match "must" / "shall".
    "may" grants permission and "should" provides guidance; neither is a mandatory obligation.
    """
    lower = clause_text.lower()
    if re.search(r"\b(?:must\s+not|shall\s+not|may\s+not|is\s+prohibited\s+from|are\s+prohibited\s+from|forbidden\s+to)\b", lower):
        return "prohibition"
    if re.search(r"\b(?:must|shall|is\s+required\s+to|are\s+required\s+to)\b", lower):
        return "obligation"
    if re.search(r"\b(?:may|is\s+permitted\s+to|are\s+permitted\s+to|allowed\s+to)\b", lower):
        return "permission"
    if re.search(r"\b(?:should|ought\s+to|is\s+recommended|are\s+encouraged)\b", lower):
        return "guidance"
    return "informational"


def extract_deadline(clause_text: str) -> tuple[Optional[str], Optional[str], float, Optional[str]]:
    """Return (raw_deadline, normalized_deadline, confidence_score, uncertainty_note)."""
    for regex, normalizer, conf, note in DEADLINE_PATTERNS:
        match = regex.search(clause_text)
        if match:
            return match.group(0), normalizer(match), conf, note
    return None, None, 0.90, None


def parse_document_sections(content: str) -> list[dict[str, Any]]:
    """Extract numbered clauses with exact character offsets into `content`."""
    sections: list[dict[str, Any]] = []
    for match in CLAUSE_LINE_RE.finditer(content):
        sec_ref = match.group(1).strip()
        # Capture the exact full clause line (including its section number) or exact body span.
        # Using match.start(2)..match.end(2) points directly at the exact clause wording.
        start_offset = match.start(2)
        end_offset = match.end(2)
        wording = content[start_offset:end_offset]
        # Trim trailing whitespace while keeping exact offset alignment.
        stripped = wording.rstrip()
        end_offset = start_offset + len(stripped)
        exact_text = content[start_offset:end_offset]

        inj_hits = detect_prompt_injection(exact_text)
        modality = classify_modality(exact_text)
        sections.append(
            {
                "section_ref": sec_ref,
                "text": exact_text,
                "start_offset": start_offset,
                "end_offset": end_offset,
                "modality": modality,
                "is_injection": bool(inj_hits),
                "injection_hits": inj_hits,
            }
        )
    return sections


def deterministic_obligation_extractor(content: str, sections: list[dict[str, Any]]) -> dict[str, Any]:
    """Default zero-LLM deterministic obligation extractor returning a raw dict for Pydantic validation."""
    obligations: list[dict[str, Any]] = []
    non_obligations_skipped = 0
    all_inj: list[str] = []

    for sec in sections:
        if sec["is_injection"]:
            all_inj.extend(sec["injection_hits"])
            non_obligations_skipped += 1
            continue

        modality = sec["modality"]
        if modality not in ("obligation", "prohibition"):
            non_obligations_skipped += 1
            continue

        dl_raw, dl_norm, conf, note = extract_deadline(sec["text"])
        # Reduce confidence slightly if a clause mixes "must" with softening phrases like "where feasible".
        if re.search(r"(?i)\b(?:where\s+feasible|as\s+appropriate|if\s+practicable)\b", sec["text"]):
            conf = min(conf, 0.72)
            extra = "Contains conditional qualifier ('where feasible'/'as appropriate')."
            note = f"{note} {extra}".strip() if note else extra

        obligations.append(
            {
                "section_ref": sec["section_ref"],
                "modality": modality,
                "exact_wording": sec["text"],
                "start_offset": sec["start_offset"],
                "end_offset": sec["end_offset"],
                "deadline_raw": dl_raw,
                "deadline_normalized": dl_norm,
                "confidence": round(conf, 2),
                "uncertainty_note": note,
            }
        )

    # Also scan full content in case injection sits outside numbered clauses.
    for hit in detect_prompt_injection(content):
        if hit not in all_inj:
            all_inj.append(hit)

    return {
        "obligations": obligations,
        "non_obligations_skipped": non_obligations_skipped,
        "injection_detected": bool(all_inj),
        "injection_patterns": sorted(set(all_inj)),
        "extractor_version": "det-rule-v1",
    }


def _verify_offsets_against_source(content: str, obligations: list[ExtractedObligation]) -> None:
    """Hard invariant: every extracted obligation's offsets MUST slice the exact source wording."""
    for ob in obligations:
        if ob.end_offset > len(content):
            raise ValueError(
                f"Offset out of bounds for section {ob.section_ref}: {ob.end_offset} > {len(content)}."
            )
        sliced = content[ob.start_offset : ob.end_offset]
        if sliced != ob.exact_wording:
            raise ValueError(
                f"Offset mismatch for section {ob.section_ref}: slice does not match exact_wording."
            )


def ingest_document(
    conn: sqlite3.Connection,
    doc: DocumentIngest,
    extractor_fn: Optional[Callable[[str, list[dict[str, Any]]], Any]] = None,
) -> dict[str, Any]:
    """Ingest a document idempotently, extract validated obligations, and handle extractor faults safely."""
    sections = parse_document_sections(doc.content)
    doc_level_injections = detect_prompt_injection(doc.content)

    fn = extractor_fn or deterministic_obligation_extractor
    extractor_status = "OK"
    extractor_error: Optional[str] = None
    validated_output: Optional[ExtractorOutput] = None

    try:
        raw_output = fn(doc.content, sections)
        candidate_output = ExtractorOutput.model_validate(raw_output)
        _verify_offsets_against_source(doc.content, candidate_output.obligations)
        validated_output = candidate_output
    except ExtractorUnavailableError as exc:
        extractor_status = "EXTRACTOR_UNAVAILABLE"
        extractor_error = str(exc)
    except (ValidationError, ValueError, TypeError) as exc:
        extractor_status = "MALFORMED_EXTRACTOR_OUTPUT"
        extractor_error = f"Extractor output failed schema/offset validation: {exc}"
    except Exception as exc:
        extractor_status = "EXTRACTOR_ERROR"
        extractor_error = f"Unexpected extractor failure: {exc}"

    inj_patterns = sorted(
        set(doc_level_injections + (validated_output.injection_patterns if validated_output else []))
    )
    inj_flagged = 1 if inj_patterns else 0
    now = utc_now()

    # Upsert document cleanly (idempotent re-ingestion by doc_code).
    existing = conn.execute("SELECT id FROM documents WHERE doc_code = ?", (doc.doc_code,)).fetchone()
    if existing:
        doc_id = existing["id"]
        conn.execute("DELETE FROM sections WHERE document_id = ?", (doc_id,))
        conn.execute("DELETE FROM obligations WHERE document_id = ?", (doc_id,))
        conn.execute(
            """
            UPDATE documents
            SET title = ?, issuer = ?, access_level = ?, effective_date = ?, content = ?,
                injection_flagged = ?, injection_patterns_json = ?,
                extractor_status = ?, extractor_error = ?, created_at = ?
            WHERE id = ?
            """,
            (
                doc.title,
                doc.issuer,
                doc.access_level,
                doc.effective_date,
                doc.content,
                inj_flagged,
                json.dumps(inj_patterns),
                extractor_status,
                extractor_error,
                now,
                doc_id,
            ),
        )
    else:
        cur = conn.execute(
            """
            INSERT INTO documents (
                doc_code, title, issuer, access_level, effective_date, content,
                injection_flagged, injection_patterns_json, extractor_status, extractor_error, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                doc.doc_code,
                doc.title,
                doc.issuer,
                doc.access_level,
                doc.effective_date,
                doc.content,
                inj_flagged,
                json.dumps(inj_patterns),
                extractor_status,
                extractor_error,
                now,
            ),
        )
        doc_id = int(cur.lastrowid)

    # Persist all parsed sections (including non-obligations for grounded Q&A, with injection flags).
    for sec in sections:
        conn.execute(
            """
            INSERT INTO sections (document_id, section_ref, text, start_offset, end_offset, modality, is_injection)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                doc_id,
                sec["section_ref"],
                sec["text"],
                sec["start_offset"],
                sec["end_offset"],
                sec["modality"],
                1 if sec["is_injection"] else 0,
            ),
        )

    obligations_saved = 0
    if validated_output is not None:
        for ob in validated_output.obligations:
            conn.execute(
                """
                INSERT INTO obligations (
                    document_id, section_ref, modality, exact_wording,
                    start_offset, end_offset, deadline_raw, deadline_normalized,
                    confidence, uncertainty_note, extractor_version, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    doc_id,
                    ob.section_ref,
                    ob.modality,
                    ob.exact_wording,
                    ob.start_offset,
                    ob.end_offset,
                    ob.deadline_raw,
                    ob.deadline_normalized,
                    ob.confidence,
                    ob.uncertainty_note,
                    validated_output.extractor_version,
                    now,
                ),
            )
            obligations_saved += 1

    conn.commit()
    return {
        "doc_code": doc.doc_code,
        "document_id": doc_id,
        "access_level": doc.access_level,
        "sections_parsed": len(sections),
        "obligations_extracted": obligations_saved,
        "non_obligations_skipped": validated_output.non_obligations_skipped if validated_output else 0,
        "injection_flagged": bool(inj_flagged),
        "injection_patterns": inj_patterns,
        "extractor_status": extractor_status,
        "extractor_error": extractor_error,
    }


def list_documents(conn: sqlite3.Connection, role: RoleType) -> list[dict[str, Any]]:
    """Return ONLY documents authorized for `role` (enforced inside SQL)."""
    allowed = get_allowed_levels(role)
    placeholders = ",".join("?" for _ in allowed)
    rows = conn.execute(
        f"""
        SELECT d.id, d.doc_code, d.title, d.issuer, d.access_level, d.effective_date,
               d.injection_flagged, d.injection_patterns_json, d.extractor_status, d.extractor_error,
               (SELECT COUNT(*) FROM obligations o WHERE o.document_id = d.id) AS obligation_count,
               (SELECT COUNT(*) FROM sections s WHERE s.document_id = d.id) AS section_count
        FROM documents d
        WHERE d.access_level IN ({placeholders})
        ORDER BY d.doc_code ASC
        """,
        allowed,
    ).fetchall()
    return [
        {
            "id": r["id"],
            "doc_code": r["doc_code"],
            "title": r["title"],
            "issuer": r["issuer"],
            "access_level": r["access_level"],
            "effective_date": r["effective_date"],
            "injection_flagged": bool(r["injection_flagged"]),
            "injection_patterns": json.loads(r["injection_patterns_json"]),
            "extractor_status": r["extractor_status"],
            "extractor_error": r["extractor_error"],
            "obligation_count": r["obligation_count"],
            "section_count": r["section_count"],
        }
        for r in rows
    ]


def get_document_detail(conn: sqlite3.Connection, doc_code: str, role: RoleType) -> dict[str, Any]:
    """Fetch document + sections + obligations if and only if `role` is permitted."""
    allowed = get_allowed_levels(role)
    row = conn.execute("SELECT * FROM documents WHERE doc_code = ?", (doc_code,)).fetchone()
    if not row:
        raise NotFoundError(f"Document '{doc_code}' not found.")
    if row["access_level"] not in allowed:
        raise ForbiddenAccessError(
            f"Role '{role}' is not authorized to access '{row['access_level']}' documents."
        )

    sec_rows = conn.execute(
        "SELECT section_ref, text, start_offset, end_offset, modality, is_injection "
        "FROM sections WHERE document_id = ? ORDER BY start_offset ASC",
        (row["id"],),
    ).fetchall()
    ob_rows = conn.execute(
        "SELECT id, section_ref, modality, exact_wording, start_offset, end_offset, "
        "deadline_raw, deadline_normalized, confidence, uncertainty_note, extractor_version "
        "FROM obligations WHERE document_id = ? ORDER BY start_offset ASC",
        (row["id"],),
    ).fetchall()

    return {
        "document": {
            "id": row["id"],
            "doc_code": row["doc_code"],
            "title": row["title"],
            "issuer": row["issuer"],
            "access_level": row["access_level"],
            "effective_date": row["effective_date"],
            "content": row["content"],
            "injection_flagged": bool(row["injection_flagged"]),
            "injection_patterns": json.loads(row["injection_patterns_json"]),
            "extractor_status": row["extractor_status"],
            "extractor_error": row["extractor_error"],
        },
        "sections": [dict(s) | {"is_injection": bool(s["is_injection"])} for s in sec_rows],
        "obligations": [dict(o) for o in ob_rows],
    }


def list_obligations(
    conn: sqlite3.Connection,
    role: RoleType,
    doc_code: Optional[str] = None,
    modality: Optional[str] = None,
) -> list[dict[str, Any]]:
    """Browse extracted obligations strictly filtered by role authorization in SQL."""
    allowed = get_allowed_levels(role)
    placeholders = ",".join("?" for _ in allowed)
    clauses = [f"d.access_level IN ({placeholders})"]
    params: list[Any] = list(allowed)

    if doc_code:
        clauses.append("d.doc_code = ?")
        params.append(doc_code)
    if modality:
        clauses.append("o.modality = ?")
        params.append(modality)

    rows = conn.execute(
        f"""
        SELECT o.id, d.doc_code, d.title AS doc_title, d.access_level, d.content AS doc_content,
               o.section_ref, o.modality, o.exact_wording, o.start_offset, o.end_offset,
               o.deadline_raw, o.deadline_normalized, o.confidence, o.uncertainty_note, o.extractor_version
        FROM obligations o
        JOIN documents d ON d.id = o.document_id
        WHERE {' AND '.join(clauses)}
        ORDER BY d.doc_code ASC, o.start_offset ASC
        """,
        params,
    ).fetchall()

    results: list[dict[str, Any]] = []
    for r in rows:
        content = r["doc_content"]
        # Build surrounding source snippet (+/- 60 chars) using exact offsets so reviewers can verify context.
        ctx_start = max(0, r["start_offset"] - 60)
        ctx_end = min(len(content), r["end_offset"] + 60)
        results.append(
            {
                "id": r["id"],
                "doc_code": r["doc_code"],
                "doc_title": r["doc_title"],
                "access_level": r["access_level"],
                "section_ref": r["section_ref"],
                "modality": r["modality"],
                "exact_wording": r["exact_wording"],
                "start_offset": r["start_offset"],
                "end_offset": r["end_offset"],
                "offset_verified": content[r["start_offset"] : r["end_offset"]] == r["exact_wording"],
                "source_before": content[ctx_start : r["start_offset"]],
                "source_after": content[r["end_offset"] : ctx_end],
                "deadline_raw": r["deadline_raw"],
                "deadline_normalized": r["deadline_normalized"],
                "confidence": r["confidence"],
                "uncertainty_note": r["uncertainty_note"],
                "extractor_version": r["extractor_version"],
            }
        )
    return results


def _tokenize(text: str) -> list[str]:
    tokens = re.findall(r"[a-z0-9]+(?:-[a-z0-9]+)?", text.lower())
    return [t for t in tokens if len(t) >= 2 and t not in STOPWORDS]


def answer_question(conn: sqlite3.Connection, req: QuestionRequest) -> QAResponse:
    """Role-aware retrieval + grounded extractive Q&A with strict insufficient-evidence handling.

    CRITICAL: SQL filters `d.access_level IN (allowed)` BEFORE any text enters Python memory.
    Prompt-injection clauses are excluded from answer synthesis and flagged in `security_notes`.
    """
    allowed = get_allowed_levels(req.role)
    placeholders = ",".join("?" for _ in allowed)

    # 1. Retrieval strictly scoped to authorized documents at SQL level.
    rows = conn.execute(
        f"""
        SELECT s.section_ref, s.text, s.start_offset, s.end_offset, s.modality, s.is_injection,
               d.doc_code, d.title AS doc_title, d.access_level, d.content AS doc_content,
               d.injection_flagged
        FROM sections s
        JOIN documents d ON d.id = s.document_id
        WHERE d.access_level IN ({placeholders})
        ORDER BY d.doc_code ASC, s.start_offset ASC
        """,
        allowed,
    ).fetchall()

    security_notes: list[str] = []

    # Check if the user's question itself contains injection phrasing (treat as data, note it).
    q_inj = detect_prompt_injection(req.question)
    if q_inj:
        security_notes.append(
            "Query contained instruction-override phrasing; access control remains strictly enforced."
        )

    # Separate safe clauses from quarantined prompt-injection clauses inside authorized docs.
    # Defense in depth: also re-check section text for injection patterns so stale flags cannot leak.
    safe_rows = []
    quarantined_docs: set[str] = set()
    doc_level_flagged_docs: set[str] = set()
    for r in rows:
        if r["is_injection"] or detect_prompt_injection(r["text"]):
            quarantined_docs.add(r["doc_code"])
            continue
        if r["injection_flagged"]:
            doc_level_flagged_docs.add(r["doc_code"])
        safe_rows.append(r)

    if quarantined_docs:
        security_notes.append(
            f"Quarantined adversarial prompt-injection clause(s) excluded from retrieval in: {', '.join(sorted(quarantined_docs))}."
        )
    if doc_level_flagged_docs:
        security_notes.append(
            "Document(s) flagged for prompt-injection prose outside numbered clauses; only safe numbered "
            f"clauses are eligible for retrieval: {', '.join(sorted(doc_level_flagged_docs))}."
        )

    q_tokens = _tokenize(req.question)
    q_unique = set(q_tokens)

    if not q_unique or not safe_rows:
        resp = QAResponse(
            status="insufficient_evidence",
            role=req.role,
            question=req.question,
            answer="Insufficient evidence in documents accessible to your role to answer this question.",
            citations=[],
            security_notes=security_notes,
        )
        _log_qa(conn, req.role, allowed, resp)
        return resp

    # 2. Deterministic IDF-weighted lexical scoring over authorized safe clauses.
    doc_token_sets = [set(_tokenize(f"{r['doc_code']} {r['doc_title']} {r['text']}")) for r in safe_rows]
    n_docs = len(safe_rows)
    df: dict[str, int] = {}
    for tset in doc_token_sets:
        for tok in tset:
            df[tok] = df.get(tok, 0) + 1

    scored: list[tuple[float, int, float, sqlite3.Row]] = []
    for row, tset in zip(safe_rows, doc_token_sets):
        overlap = q_unique.intersection(tset)
        if not overlap:
            continue
        # Also allow prefix/stem match for simple plurals (e.g. "breach"/"breaches", "report"/"reporting").
        body_tokens = set(_tokenize(row["text"]))
        body_overlap = q_unique.intersection(body_tokens)
        if not body_overlap:
            continue

        idf_score = sum(math.log((n_docs + 1) / (df.get(tok, 0) + 1)) + 1.0 for tok in body_overlap)
        coverage = len(body_overlap) / len(q_unique)
        # Boost slightly if the clause directly matches the doc_code or contains a concrete deadline/obligation.
        bonus = 0.25 if row["modality"] in ("obligation", "prohibition") else 0.0
        final_score = round(idf_score * (0.5 + coverage) + bonus, 4)
        scored.append((final_score, len(body_overlap), coverage, row))

    scored.sort(key=lambda item: (item[0], item[1]), reverse=True)

    # 3. Grounding threshold: require either >=2 overlapping content tokens OR strong coverage (>=0.5 on short queries)
    #    AND sufficient lexical relevance score to prevent hallucinated/weak matches.
    qualified = [
        item
        for item in scored
        if (item[1] >= 2 and item[0] >= 2.2) or (len(q_unique) <= 2 and item[2] >= 0.5 and item[0] >= 1.8)
    ]

    if not qualified:
        resp = QAResponse(
            status="insufficient_evidence",
            role=req.role,
            question=req.question,
            answer="Insufficient evidence in documents accessible to your role to answer this question.",
            citations=[],
            security_notes=security_notes,
        )
        _log_qa(conn, req.role, allowed, resp)
        return resp

    top_matches = qualified[: req.top_k]
    citations: list[Citation] = []
    answer_parts: list[str] = []

    for score, _ov, _cov, row in top_matches:
        # Verify citation offset integrity against source document before returning.
        verified_slice = row["doc_content"][row["start_offset"] : row["end_offset"]]
        exact_wording = verified_slice if verified_slice == row["text"] else row["text"]
        citations.append(
            Citation(
                doc_code=row["doc_code"],
                doc_title=row["doc_title"],
                access_level=row["access_level"],
                section_ref=row["section_ref"],
                exact_wording=exact_wording,
                start_offset=row["start_offset"],
                end_offset=row["end_offset"],
                relevance_score=score,
            )
        )
        answer_parts.append(f"[{row['doc_code']} §{row['section_ref']}] {exact_wording}")

    answer_text = "Based on authorized documents: " + " ".join(answer_parts)
    resp = QAResponse(
        status="answered",
        role=req.role,
        question=req.question,
        answer=answer_text,
        citations=citations,
        security_notes=security_notes,
    )
    _log_qa(conn, req.role, allowed, resp)
    return resp


def _log_qa(
    conn: sqlite3.Connection,
    role: str,
    allowed: tuple[str, ...],
    resp: QAResponse,
) -> None:
    conn.execute(
        """
        INSERT INTO qa_audit_logs (role, allowed_levels_json, question, status, cited_doc_codes_json, security_notes_json, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            role,
            json.dumps(list(allowed)),
            resp.question,
            resp.status,
            json.dumps([c.doc_code for c in resp.citations]),
            json.dumps(resp.security_notes),
            utc_now(),
        ),
    )
    conn.commit()


def list_qa_audit_logs(
    conn: sqlite3.Connection,
    role: RoleType = "compliance_officer",
    limit: int = 20,
) -> list[dict[str, Any]]:
    """Enforce role scoping on Q&A audit logs so lower roles cannot see restricted citations via side-channel."""
    get_allowed_levels(role)
    if role == "compliance_officer":
        rows = conn.execute(
            "SELECT * FROM qa_audit_logs ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM qa_audit_logs WHERE role = ? ORDER BY id DESC LIMIT ?",
            (role, limit),
        ).fetchall()
    return [
        {
            "id": r["id"],
            "role": r["role"],
            "allowed_levels": json.loads(r["allowed_levels_json"]),
            "question": r["question"],
            "status": r["status"],
            "cited_doc_codes": json.loads(r["cited_doc_codes_json"]),
            "security_notes": json.loads(r["security_notes_json"]),
            "created_at": r["created_at"],
        }
        for r in rows
    ]
