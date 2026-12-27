"""FastAPI application + Jinja2 review interface for Option B: Regulatory & Document Intelligence."""
from __future__ import annotations

import pathlib
from contextlib import asynccontextmanager
from typing import Optional

from fastapi import FastAPI, Form, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from db import get_connection, init_db
from models import DocumentIngest, QuestionRequest, RoleType
from service import (
    DocIntelError,
    ROLE_ALLOWED_LEVELS,
    answer_question,
    get_document_detail,
    ingest_document,
    list_documents,
    list_obligations,
    list_qa_audit_logs,
)

BASE_DIR = pathlib.Path(__file__).resolve().parent
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))

@asynccontextmanager
async def lifespan(_app: FastAPI):
    conn = get_connection()
    try:
        init_db(conn)
    finally:
        conn.close()
    yield


app = FastAPI(
    title="V-TEKI Option B — Regulatory & Document Intelligence",
    version="1.0.0",
    description="Deterministic obligation register with exact source offsets, role-aware retrieval access control, prompt-injection quarantine, and grounded Q&A.",
    lifespan=lifespan,
)


@app.exception_handler(DocIntelError)
async def doc_intel_error_handler(_request: Request, exc: DocIntelError) -> JSONResponse:
    return JSONResponse(status_code=exc.status_code, content={"detail": exc.message})


# ---------------------- JSON API ----------------------


@app.get("/api/health")
def api_health() -> dict[str, str]:
    return {"status": "ok", "option": "B"}


@app.get("/api/roles")
def api_roles() -> dict[str, object]:
    return {"roles": {k: list(v) for k, v in ROLE_ALLOWED_LEVELS.items()}}


@app.get("/api/documents")
def api_list_documents(role: RoleType = Query(default="viewer")) -> dict[str, object]:
    conn = get_connection()
    try:
        docs = list_documents(conn, role=role)
        return {"role": role, "count": len(docs), "documents": docs}
    finally:
        conn.close()


@app.post("/api/documents", status_code=201)
def api_ingest_document(payload: DocumentIngest) -> dict[str, object]:
    conn = get_connection()
    try:
        return ingest_document(conn, payload)
    finally:
        conn.close()


@app.get("/api/documents/{doc_code}")
def api_get_document(doc_code: str, role: RoleType = Query(default="viewer")) -> dict[str, object]:
    conn = get_connection()
    try:
        return get_document_detail(conn, doc_code=doc_code, role=role)
    finally:
        conn.close()


@app.get("/api/obligations")
def api_list_obligations(
    role: RoleType = Query(default="viewer"),
    doc_code: Optional[str] = Query(default=None),
    modality: Optional[str] = Query(default=None),
) -> dict[str, object]:
    conn = get_connection()
    try:
        items = list_obligations(conn, role=role, doc_code=doc_code, modality=modality)
        return {"role": role, "count": len(items), "obligations": items}
    finally:
        conn.close()


@app.post("/api/qa")
def api_qa(payload: QuestionRequest) -> dict[str, object]:
    conn = get_connection()
    try:
        resp = answer_question(conn, payload)
        return resp.model_dump()
    finally:
        conn.close()


@app.get("/api/qa/audit")
def api_qa_audit(role: RoleType = Query(default="viewer")) -> dict[str, object]:
    conn = get_connection()
    try:
        logs = list_qa_audit_logs(conn, role=role)
        return {"count": len(logs), "logs": logs}
    finally:
        conn.close()


# ---------------------- Server-Rendered Review UI ----------------------


@app.get("/", response_class=HTMLResponse)
def ui_home(
    request: Request,
    role: RoleType = Query(default="viewer"),
    doc_code: Optional[str] = Query(default=None),
    question: Optional[str] = Query(default=None),
    message: Optional[str] = Query(default=None),
    error: Optional[str] = Query(default=None),
) -> HTMLResponse:
    conn = get_connection()
    try:
        docs = list_documents(conn, role=role)
        obligations = list_obligations(conn, role=role, doc_code=doc_code or None)
        qa_result = None
        if question and len(question.strip()) >= 3:
            qa_result = answer_question(conn, QuestionRequest(role=role, question=question.strip())).model_dump()
        audit_logs = list_qa_audit_logs(conn, role=role, limit=10)
    finally:
        conn.close()

    return templates.TemplateResponse(
        request,
        "index.html",
        {
            "role": role,
            "allowed_levels": list(ROLE_ALLOWED_LEVELS[role]),
            "documents": docs,
            "obligations": obligations,
            "selected_doc_code": doc_code or "",
            "question": question or "",
            "qa_result": qa_result,
            "audit_logs": audit_logs,
            "message": message,
            "error": error,
        },
    )


@app.get("/documents/{doc_code}", response_class=HTMLResponse)
def ui_document_detail(
    request: Request,
    doc_code: str,
    role: RoleType = Query(default="viewer"),
) -> HTMLResponse:
    conn = get_connection()
    try:
        detail = get_document_detail(conn, doc_code=doc_code, role=role)
    except DocIntelError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
    finally:
        conn.close()

    return templates.TemplateResponse(
        request,
        "document.html",
        {
            "role": role,
            "detail": detail,
        },
    )


@app.post("/ui/documents")
def ui_ingest_document(
    role: str = Form("compliance_officer"),
    doc_code: str = Form(...),
    title: str = Form(...),
    issuer: str = Form(...),
    access_level: str = Form("public"),
    effective_date: str = Form("2026-12-01"),
    content: str = Form(...),
) -> RedirectResponse:
    conn = get_connection()
    try:
        res = ingest_document(
            conn,
            DocumentIngest(
                doc_code=doc_code,
                title=title,
                issuer=issuer,
                access_level=access_level,  # type: ignore[arg-type]
                effective_date=effective_date,
                content=content,
            ),
        )
        return RedirectResponse(
            url=f"/?role={role}&message=Ingested+{res['doc_code']}+({res['obligations_extracted']}+obligations)",
            status_code=303,
        )
    except Exception as exc:
        return RedirectResponse(url=f"/?role={role}&error={str(exc)}", status_code=303)
    finally:
        conn.close()
