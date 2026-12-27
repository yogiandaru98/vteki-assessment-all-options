"""FastAPI application + Jinja2 fraud-risk investigation UI for Option A."""
from __future__ import annotations

import pathlib
from contextlib import asynccontextmanager
from typing import Optional

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.templating import Jinja2Templates

from db import get_connection, get_db_path, init_db
from models import ScoringMethod
from service import (
    DEFAULT_AS_OF,
    FEATURE_DOCUMENTATION,
    RiskAppError,
    get_customer_detail,
    get_evaluation_report,
    get_quarantine_records,
    get_review_queue,
    ingest_raw_directory,
)

BASE_DIR = pathlib.Path(__file__).resolve().parent
RAW_DIR = BASE_DIR / "data" / "raw"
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
    title="V-TEKI Option A — Fraud & Risk Intelligence",
    version="1.0.0",
    description="Point-in-time fraud-risk review queue with quarantine ingestion, explainable rule baseline, unsupervised Isolation Forest comparison, and honest label diagnostics.",
    lifespan=lifespan,
)


@app.exception_handler(RiskAppError)
async def risk_error_handler(_request: Request, exc: RiskAppError) -> JSONResponse:
    return JSONResponse(status_code=exc.status_code, content={"detail": exc.message})


# ---------------------- JSON API ----------------------


@app.get("/api/health")
def api_health() -> dict[str, str]:
    return {"status": "ok", "option": "A"}


@app.get("/api/queue")
def api_queue(
    as_of: str = Query(default=DEFAULT_AS_OF),
    limit: int = Query(default=20, ge=1, le=200),
    method: ScoringMethod = Query(default="rule"),
) -> dict[str, object]:
    conn = get_connection()
    try:
        return get_review_queue(conn, as_of=as_of, limit=limit, method=method).model_dump()
    finally:
        conn.close()


@app.get("/api/customers/{customer_id}")
def api_customer_detail(
    customer_id: str,
    as_of: str = Query(default=DEFAULT_AS_OF),
) -> dict[str, object]:
    conn = get_connection()
    try:
        return get_customer_detail(conn, customer_id=customer_id, as_of=as_of)
    finally:
        conn.close()


@app.get("/api/quarantine")
def api_quarantine(limit: int = Query(default=100, ge=1, le=500)) -> dict[str, object]:
    conn = get_connection()
    try:
        return get_quarantine_records(conn, limit=limit)
    finally:
        conn.close()


@app.get("/api/evaluation")
def api_evaluation(as_of: str = Query(default=DEFAULT_AS_OF)) -> dict[str, object]:
    conn = get_connection()
    try:
        return get_evaluation_report(conn, as_of=as_of)
    finally:
        conn.close()


@app.post("/api/ingest")
def api_reingest() -> dict[str, object]:
    conn = get_connection()
    try:
        return ingest_raw_directory(conn, RAW_DIR, db_path=get_db_path()).model_dump()
    finally:
        conn.close()


# ---------------------- Server-Rendered Investigation UI ----------------------


@app.get("/", response_class=HTMLResponse)
def ui_queue(
    request: Request,
    as_of: str = Query(default=DEFAULT_AS_OF),
    limit: int = Query(default=20, ge=1, le=100),
    method: ScoringMethod = Query(default="rule"),
) -> HTMLResponse:
    conn = get_connection()
    try:
        q = get_review_queue(conn, as_of=as_of, limit=limit, method=method).model_dump()
        quarantine = get_quarantine_records(conn, limit=15)
        eval_report = get_evaluation_report(conn, as_of=as_of)
    except RiskAppError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
    finally:
        conn.close()

    return templates.TemplateResponse(
        request,
        "index.html",
        {
            "queue_data": q,
            "quarantine": quarantine,
            "eval_report": eval_report,
            "features_doc": FEATURE_DOCUMENTATION,
        },
    )


@app.get("/customers/{customer_id}", response_class=HTMLResponse)
def ui_customer_detail(
    request: Request,
    customer_id: str,
    as_of: str = Query(default=DEFAULT_AS_OF),
) -> HTMLResponse:
    conn = get_connection()
    try:
        detail = get_customer_detail(conn, customer_id=customer_id, as_of=as_of)
    except RiskAppError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
    finally:
        conn.close()

    return templates.TemplateResponse(
        request,
        "customer.html",
        {
            "detail": detail,
        },
    )
