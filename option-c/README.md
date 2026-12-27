# Option C — Agentic Workforce Automation

Deterministic operational request workflow with structured extraction, explicit policy routing, human approval gating, bounded tool retries, two-layer idempotency, SQLite persistence, and append-only audit trail.

## Quickstart (Clean Machine)

```bash
cd option-c
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows: .venv\Scripts\activate
pip install -r requirements.txt

# 1. Generate deterministic synthetic data (seed=42) into SQLite
python seed.py

# 2. Run automated tests (normal + negative/challenge cases)
pytest -v

# 3. Start application + monitoring UI
uvicorn app:app --reload --port 8003
```

Open `http://127.0.0.1:8003` for the workflow monitoring UI, or `http://127.0.0.1:8003/docs` for interactive OpenAPI docs.

## Architecture Overview

- `models.py` — Pydantic v2 schemas for intake validation, structured extraction, policy decisions, and tool outcomes.
- `db.py` — SQLite schema (`employees`, `requests`, `tool_executions`, `mock_tool_ledger`, `tool_faults`, `audit_logs`) with explicit parameterized SQL and uniqueness constraints.
- `service.py` — Pure business logic separated from HTTP:
  - `parse_idr_amount`: handles mixed Indonesian/US grouping & decimal notations (`IDR 12.500.000`, `Rp 4,750,000`, `Rp 15.250.000,00`, `Rp9.999.000,-`) using `Decimal`.
  - `extract_request_fields`: deterministic classifier/extractor + policy-bypass phrase detector.
  - `evaluate_policy`: maps extracted fields strictly to `WRITTEN_POLICY`.
  - `process_approval_decision`: enforces directory verification, role authorization, and separation of duties (no self-approval). Rejections set `status=REJECTED` with `approved_by=NULL` (the rejector is recorded in the append-only audit log as `REQUEST_REJECTED`), and never execute a tool.
  - `retry_failed_request`: authorizes retries only for roles in a consequential request's `required_roles` (with an existing approval) or, for routine requests, `manager`/`it_admin`/`finance_approver`; denials are audited as `UNAUTHORIZED_RETRY_ATTEMPT` (HTTP 403).
  - `execute_request_tool`: bounded retries + two-layer idempotency (`tool_executions` + `mock_tool_ledger`).
- `app.py` + `templates/` — FastAPI REST endpoints using a lifespan context manager (idempotent DB init, preserving `OPTION_C_DB_PATH`) and a minimal Jinja2 server-rendered UI.
- `evidence/pytest_output.txt` — full `pytest -v` run captured from the repo `.venv`.
- `seed.py` — Fixed-seed (`42`) generator producing 6 employees and 23 raw synthetic payloads (20 valid/ambiguous, 1 duplicate, 2 malformed).

## Explicit Assumptions

1. **Deterministic over LLM:** Operational intake and policy routing are solved deterministically (zero LLM/external API) to eliminate hallucinated approvals, non-deterministic parsing, and external data exposure. The extractor sits behind `extract_request_fields(intake) -> ExtractionResult` so an optional LLM classifier could be plugged in behind the same Pydantic schema if unstructured variety grows.
2. **Written Approval Policy Thresholds:**
   - All `invoice_payment` requests are consequential (`<= IDR 10,000,000`: `manager` or `finance_approver`; `> IDR 10,000,000`: `finance_approver` only).
   - `system_access`: production/admin requires `it_admin`; non-production auto-executes.
   - `leave_request`: `> 3 days` requires `manager`; `<= 3 days` auto-executes.
   - `equipment_request`: `> IDR 5,000,000` requires `manager` or `finance_approver`; `<= IDR 5,000,000` auto-executes.
3. **Separation of Duties:** Even an employee holding an approver role cannot approve their own request.
4. **Authentication Scope:** Approver identity is selected from the employee directory for local demo/testing; in production, `actor_id` would come from verified SSO/JWT claims, never from request body parameters.

## Known Limitations

- Keyword-based classification can route multi-topic requests to `NEEDS_CLARIFICATION` rather than splitting them into sub-requests.
- Retries run synchronously in-request for simplicity (acceptable for mock tools; production should offload retries to a background worker queue with exponential backoff + jitter).
- SQLite single-writer lock is sufficient for a vertical slice; production concurrency should move to PostgreSQL with row-level `SELECT ... FOR UPDATE` locks around approval/execution transitions.
