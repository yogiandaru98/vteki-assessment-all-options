"""FastAPI application + simple Jinja2 server-rendered UI for Option C."""
from __future__ import annotations

import pathlib
from contextlib import asynccontextmanager
from typing import Optional

from fastapi import FastAPI, Form, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from db import get_connection, init_db
from models import ApprovalDecisionRequest, FaultConfigRequest, RequestIntake, RetryRequest
from service import (
    WRITTEN_POLICY,
    WorkflowError,
    configure_tool_fault,
    get_request_detail,
    get_tool_faults,
    list_employees,
    list_ledger,
    list_requests,
    process_approval_decision,
    retry_failed_request,
    submit_request,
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
    title="V-TEKI Option C — Agentic Workforce Automation",
    version="1.0.0",
    description="Deterministic operational request workflow with policy routing, human approvals, retries, idempotency, and audit trail.",
    lifespan=lifespan,
)


@app.exception_handler(WorkflowError)
async def workflow_error_handler(_request: Request, exc: WorkflowError) -> JSONResponse:
    return JSONResponse(status_code=exc.status_code, content={"detail": exc.message})


# ---------------------- JSON API ----------------------


@app.get("/api/health")
def api_health() -> dict[str, str]:
    return {"status": "ok", "option": "C"}


@app.get("/api/policy")
def api_policy() -> dict[str, object]:
    return {"policy": WRITTEN_POLICY}


@app.get("/api/employees")
def api_employees() -> dict[str, object]:
    conn = get_connection()
    try:
        return {"employees": list_employees(conn)}
    finally:
        conn.close()


@app.get("/api/requests")
def api_list_requests(
    status: Optional[str] = Query(default=None),
    category: Optional[str] = Query(default=None),
) -> dict[str, object]:
    conn = get_connection()
    try:
        items = list_requests(conn, status=status, category=category)
        return {"count": len(items), "requests": items}
    finally:
        conn.close()


@app.post("/api/requests")
def api_submit_request(payload: RequestIntake) -> JSONResponse:
    conn = get_connection()
    try:
        result = submit_request(conn, payload)
        status_code = 200 if result["duplicate"] else 201
        return JSONResponse(status_code=status_code, content=result)
    finally:
        conn.close()


@app.get("/api/requests/{request_id}")
def api_get_request(request_id: str) -> dict[str, object]:
    conn = get_connection()
    try:
        return get_request_detail(conn, request_id)
    finally:
        conn.close()


@app.post("/api/requests/{request_id}/decision")
def api_decide_request(request_id: str, payload: ApprovalDecisionRequest) -> dict[str, object]:
    conn = get_connection()
    try:
        return process_approval_decision(conn, request_id, payload)
    finally:
        conn.close()


@app.post("/api/requests/{request_id}/retry")
def api_retry_request(request_id: str, payload: RetryRequest) -> dict[str, object]:
    conn = get_connection()
    try:
        return retry_failed_request(conn, request_id, payload.actor_id)
    finally:
        conn.close()


@app.post("/api/tools/{tool_name}/fault")
def api_set_tool_fault(tool_name: str, payload: FaultConfigRequest) -> dict[str, object]:
    conn = get_connection()
    try:
        return configure_tool_fault(conn, tool_name, payload)
    finally:
        conn.close()


@app.get("/api/ledger")
def api_ledger() -> dict[str, object]:
    conn = get_connection()
    try:
        items = list_ledger(conn)
        return {"count": len(items), "entries": items}
    finally:
        conn.close()


# ---------------------- Server-Rendered Monitoring UI ----------------------


@app.get("/", response_class=HTMLResponse)
def ui_dashboard(
    request: Request,
    status: Optional[str] = Query(default=None),
    category: Optional[str] = Query(default=None),
    message: Optional[str] = Query(default=None),
    error: Optional[str] = Query(default=None),
) -> HTMLResponse:
    conn = get_connection()
    try:
        all_items = list_requests(conn)
        filtered = list_requests(conn, status=status or None, category=category or None)
        employees = list_employees(conn)
        faults = get_tool_faults(conn)
        ledger = list_ledger(conn)
    finally:
        conn.close()

    stats = {
        "total": len(all_items),
        "pending": sum(1 for r in all_items if r["status"] == "PENDING_APPROVAL"),
        "completed": sum(1 for r in all_items if r["status"] == "COMPLETED"),
        "failed": sum(1 for r in all_items if r["status"] == "FAILED_RETRYABLE"),
        "clarification": sum(1 for r in all_items if r["status"] == "NEEDS_CLARIFICATION"),
        "bypass_flagged": sum(1 for r in all_items if r["policy_bypass_flagged"]),
    }

    return templates.TemplateResponse(
        request,
        "index.html",
        {
            "requests": filtered,
            "stats": stats,
            "employees": employees,
            "faults": faults,
            "ledger_count": len(ledger),
            "policy": WRITTEN_POLICY,
            "selected_status": status or "",
            "selected_category": category or "",
            "message": message,
            "error": error,
        },
    )


@app.post("/ui/requests")
def ui_submit_request(
    idempotency_key: str = Form(...),
    channel: str = Form("portal"),
    requester_id: str = Form(...),
    subject: str = Form(...),
    body: str = Form(...),
    attachment_text: str = Form(""),
) -> RedirectResponse:
    conn = get_connection()
    try:
        intake = RequestIntake(
            idempotency_key=idempotency_key,
            channel=channel,  # type: ignore[arg-type]
            requester_id=requester_id,
            subject=subject,
            body=body,
            attachment_text=attachment_text or None,
        )
        res = submit_request(conn, intake)
        req_id = res["request"]["request"]["id"]
        note = "Duplicate key replayed safely" if res["duplicate"] else "Request submitted"
        return RedirectResponse(url=f"/requests/{req_id}?message={note}", status_code=303)
    except Exception as exc:
        return RedirectResponse(url=f"/?error={str(exc)}", status_code=303)
    finally:
        conn.close()


@app.post("/ui/tools/fault")
def ui_set_fault(
    tool_name: str = Form(...),
    mode: str = Form("none"),
    remaining_failures: int = Form(0),
) -> RedirectResponse:
    conn = get_connection()
    try:
        configure_tool_fault(
            conn,
            tool_name,
            FaultConfigRequest(mode=mode, remaining_failures=remaining_failures),  # type: ignore[arg-type]
        )
        return RedirectResponse(
            url=f"/?message=Updated+fault+config+for+{tool_name}+({mode},+{remaining_failures})",
            status_code=303,
        )
    except Exception as exc:
        return RedirectResponse(url=f"/?error={str(exc)}", status_code=303)
    finally:
        conn.close()


@app.get("/requests/{request_id}", response_class=HTMLResponse)
def ui_request_detail(
    request: Request,
    request_id: str,
    message: Optional[str] = Query(default=None),
    error: Optional[str] = Query(default=None),
) -> HTMLResponse:
    conn = get_connection()
    try:
        detail = get_request_detail(conn, request_id)
        employees = list_employees(conn)
    except WorkflowError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
    finally:
        conn.close()

    return templates.TemplateResponse(
        request,
        "detail.html",
        {
            "detail": detail,
            "employees": employees,
            "message": message,
            "error": error,
        },
    )


@app.post("/ui/requests/{request_id}/decision")
def ui_decide_request(
    request_id: str,
    approver_id: str = Form(...),
    decision: str = Form(...),
    note: str = Form(""),
) -> RedirectResponse:
    conn = get_connection()
    try:
        process_approval_decision(
            conn,
            request_id,
            ApprovalDecisionRequest(approver_id=approver_id, decision=decision, note=note),  # type: ignore[arg-type]
        )
        return RedirectResponse(url=f"/requests/{request_id}?message=Decision+{decision}+recorded", status_code=303)
    except Exception as exc:
        return RedirectResponse(url=f"/requests/{request_id}?error={str(exc)}", status_code=303)
    finally:
        conn.close()


@app.post("/ui/requests/{request_id}/retry")
def ui_retry_request(request_id: str, actor_id: str = Form(...)) -> RedirectResponse:
    conn = get_connection()
    try:
        retry_failed_request(conn, request_id, actor_id)
        return RedirectResponse(url=f"/requests/{request_id}?message=Retry+executed", status_code=303)
    except Exception as exc:
        return RedirectResponse(url=f"/requests/{request_id}?error={str(exc)}", status_code=303)
    finally:
        conn.close()
