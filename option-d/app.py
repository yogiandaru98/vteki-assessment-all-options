"""FastAPI application + Jinja2 DPO review & remediation UI for Option D."""
from __future__ import annotations

import pathlib
from contextlib import asynccontextmanager
from typing import Optional

from fastapi import FastAPI, Form, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from db import get_connection, init_db
from models import DataSourceCreate, FindingReviewRequest
from service import (
    GOVERNANCE_DISCLAIMER,
    GovernanceError,
    get_finding_detail,
    get_source_detail,
    list_all_violations,
    list_audit_logs,
    list_findings,
    list_sources,
    register_source,
    review_finding,
    scan_source,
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
    title="V-TEKI Option D — Data Governance & Privacy Intelligence",
    version="1.0.0",
    description="Deterministic sensitive-data discovery, PII classification with false-positive suppression, zero raw PII persistence, policy evaluation, and DPO review audit trail.",
    lifespan=lifespan,
)


@app.exception_handler(GovernanceError)
async def governance_error_handler(_request: Request, exc: GovernanceError) -> JSONResponse:
    return JSONResponse(status_code=exc.status_code, content={"detail": exc.message})


# ---------------------- JSON API ----------------------


@app.get("/api/health")
def api_health() -> dict[str, str]:
    return {"status": "ok", "option": "D"}


@app.get("/api/sources")
def api_list_sources() -> dict[str, object]:
    conn = get_connection()
    try:
        items = list_sources(conn)
        return {"count": len(items), "sources": items, "disclaimer": GOVERNANCE_DISCLAIMER}
    finally:
        conn.close()


@app.post("/api/sources", status_code=201)
def api_register_source(payload: DataSourceCreate) -> dict[str, object]:
    conn = get_connection()
    try:
        src = register_source(conn, payload)
        return {"source": src}
    finally:
        conn.close()


@app.post("/api/sources/{source_code}/scan")
def api_scan_source(source_code: str) -> dict[str, object]:
    conn = get_connection()
    try:
        return scan_source(conn, source_code)
    finally:
        conn.close()


@app.get("/api/sources/{source_code}")
def api_source_detail(source_code: str) -> dict[str, object]:
    conn = get_connection()
    try:
        return get_source_detail(conn, source_code)
    finally:
        conn.close()


@app.get("/api/findings")
def api_list_findings(
    status: Optional[str] = Query(default=None),
    sensitivity: Optional[str] = Query(default=None),
    source_code: Optional[str] = Query(default=None),
) -> dict[str, object]:
    conn = get_connection()
    try:
        items = list_findings(conn, status=status, sensitivity=sensitivity, source_code=source_code)
        return {"count": len(items), "findings": items, "disclaimer": GOVERNANCE_DISCLAIMER}
    finally:
        conn.close()


@app.get("/api/findings/{finding_id}")
def api_finding_detail(finding_id: int) -> dict[str, object]:
    conn = get_connection()
    try:
        return get_finding_detail(conn, finding_id)
    finally:
        conn.close()


@app.post("/api/findings/{finding_id}/review")
def api_review_finding(finding_id: int, payload: FindingReviewRequest) -> dict[str, object]:
    conn = get_connection()
    try:
        return review_finding(conn, finding_id, payload)
    finally:
        conn.close()


@app.get("/api/policies/violations")
def api_policy_violations() -> dict[str, object]:
    conn = get_connection()
    try:
        items = list_all_violations(conn)
        return {"count": len(items), "violations": items, "disclaimer": GOVERNANCE_DISCLAIMER}
    finally:
        conn.close()


@app.get("/api/audit")
def api_audit(limit: int = Query(default=50, ge=1, le=200)) -> dict[str, object]:
    conn = get_connection()
    try:
        logs = list_audit_logs(conn, limit=limit)
        return {"count": len(logs), "audit_logs": logs}
    finally:
        conn.close()


# ---------------------- Server-Rendered Review & Remediation UI ----------------------


@app.get("/", response_class=HTMLResponse)
def ui_dashboard(
    request: Request,
    status: Optional[str] = Query(default=None),
    sensitivity: Optional[str] = Query(default=None),
    source_code: Optional[str] = Query(default=None),
    message: Optional[str] = Query(default=None),
    error: Optional[str] = Query(default=None),
) -> HTMLResponse:
    conn = get_connection()
    try:
        sources = list_sources(conn)
        findings = list_findings(conn, status=status or None, sensitivity=sensitivity or None, source_code=source_code or None)
        violations = list_all_violations(conn)
        audit_logs = list_audit_logs(conn, limit=15)
    finally:
        conn.close()

    return templates.TemplateResponse(
        request,
        "index.html",
        {
            "sources": sources,
            "findings": findings,
            "violations": violations,
            "audit_logs": audit_logs,
            "selected_status": status or "",
            "selected_sensitivity": sensitivity or "",
            "selected_source": source_code or "",
            "disclaimer": GOVERNANCE_DISCLAIMER,
            "message": message,
            "error": error,
        },
    )


@app.get("/sources/{source_code}", response_class=HTMLResponse)
def ui_source_detail(request: Request, source_code: str) -> HTMLResponse:
    conn = get_connection()
    try:
        detail = get_source_detail(conn, source_code)
    except GovernanceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
    finally:
        conn.close()

    return templates.TemplateResponse(request, "source.html", {"detail": detail})


@app.post("/ui/sources/{source_code}/scan")
def ui_scan_source(source_code: str) -> RedirectResponse:
    conn = get_connection()
    try:
        scan_source(conn, source_code)
        return RedirectResponse(url=f"/sources/{source_code}?message=Rescan+completed", status_code=303)
    except Exception as exc:
        return RedirectResponse(url=f"/?error={str(exc)}", status_code=303)
    finally:
        conn.close()


@app.post("/ui/findings/{finding_id}/review")
def ui_review_finding(
    finding_id: int,
    reviewer_id: str = Form(...),
    action: str = Form(...),
    assigned_to: str = Form(""),
    remediation_action: str = Form(""),
    note: str = Form(""),
) -> RedirectResponse:
    conn = get_connection()
    try:
        review_finding(
            conn,
            finding_id,
            FindingReviewRequest(
                reviewer_id=reviewer_id,
                action=action,  # type: ignore[arg-type]
                assigned_to=assigned_to or None,
                remediation_action=remediation_action or None,
                note=note,
            ),
        )
        return RedirectResponse(url=f"/?message=Finding+%23{finding_id}+updated+({action})", status_code=303)
    except Exception as exc:
        return RedirectResponse(url=f"/?error={str(exc)}", status_code=303)
    finally:
        conn.close()
