# Option D — Data Governance & Privacy Intelligence

Deterministic sensitive-data discovery, profiling, PII classification with structural false-positive suppression, policy evaluation, and human DPO review/remediation workflow — built with a strict **zero raw PII persistence/logging** invariant.

## Quickstart (Clean Machine)

```bash
cd option-d
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows: .venv\Scripts\activate
pip install -r requirements.txt

# 1. Generate 4 synthetic CSV sources (seed=42), register, and run discovery scan into SQLite
python seed.py

# 2. Run automated tests (including 16-digit false positive, uninformative columns, missing metadata, zero raw PII leak)
pytest -v

# 3. Start application + DPO review UI
uvicorn app:app --reload --port 8004
```

Open `http://127.0.0.1:8004` for the DPO review & remediation UI, or `http://127.0.0.1:8004/docs` for interactive OpenAPI docs.

## Architecture Overview

- `models.py` — Pydantic v2 schemas for source registration (`owner`/`description` optional to capture metadata gaps) and finding review actions (`confirm`, `false_positive`, `assign`, `remediate`).
- `db.py` — SQLite tables (`data_sources`, `column_profiles`, `findings`, `policy_violations`, `review_audit_logs`) storing ONLY aggregate statistics, hit counts/ratios, and audit metadata — never raw sensitive cell values.
- `service.py` — Pure profiling, classification, policy, and review logic:
  - `is_valid_nik_structure`: validates Indonesian 16-digit NIK structure (BPS province code, regency/district bounds, calendar DDMMYY birth date including female +40 rule) to reject 16-digit order numbers (`order_number`) as false positives.
  - `_is_uninformative_name` / `UNINFORMATIVE_COL_RE`: matches genuine placeholder names (`col_x`, `attr_7`, `field_9`, `var_1`, `c2`, `f2`, `x_3`, `data`, `val`) while rejecting ordinary names such as `code`, `city`, `customer`, or `field_name`.
  - `_classify_column` + `scan_source`: detects direct PII (including on uninformative column names like `col_x`, `attr_7`, `field_9`), embedded PII in ambiguous free-text (`support_notes`, `message`) with calibrated confidence & uncertainty notes, and quasi-identifier combinations (`date_of_birth` + `postal_code`).
  - `_evaluate_source_policies`: evaluates access exposure (`POL-ACCESS-RESTRICTED`, `POL-ACCESS-CONFIDENTIAL`), log leakage (`POL-LOG-PII-EXPOSURE`), and metadata gaps (`POL-META-MISSING-OWNER`, `POL-META-MISSING-DESCRIPTION`).
  - `SafeRedactingFilter`: defense-in-depth logging filter scrubbing emails, phones, and 16-digit IDs from log messages.
  - `review_finding`: persists DPO decisions, writes immutable `review_audit_logs`, and re-evaluates source policies when a finding is marked `false_positive`.
- `app.py` + `templates/` — FastAPI endpoints using a lifespan context manager (idempotent DB init, preserving `OPTION_D_DB_PATH`) plus Jinja2 review & remediation UI.
- `evidence/pytest_output.txt` — full `pytest -v` run captured from the repo `.venv`.
- `seed.py` — Fixed-seed (`42`) generator creating 4 synthetic CSV datasets (`crm_customers.csv`, `hr_employees.csv`, `orders.csv`, `app_logs.csv`).

## Explicit Assumptions & Honest Governance Framing

1. **No Compliance Claims:** Classifications and policy violations are heuristic discovery claims intended for human DPO review; this application never claims that a data source is "compliant" with UU PDP, GDPR, or any regulation.
2. **Zero Raw PII Storage:** Even in findings, API responses, UI views, logs, and evidence files, no raw NIK, email, phone, or bank account value is stored or emitted.
3. **Structural NIK Validation:** 16-digit candidates must pass Indonesian NIK structural rules (province prefix + valid DDMMYY / female +40 date) rather than matching `\d{16}` naively, eliminating order-number false positives.
4. **Rescan Preservation:** Re-scanning an already-registered source updates column statistics and match ratios while preserving existing human review statuses (`confirmed`, `false_positive`, `assigned`, `remediated`).

## Known Limitations

- Scans full CSV files into Python memory per source (sufficient for vertical-slice profiling; production scale should stream reservoir samples or push profiling queries directly to the data warehouse via SQL).
- Person-name detection requires column-name context + capitalization pattern to avoid flooding findings with product/city names; completely unnamed free-text person names would require a dedicated NER model.
- Access scope (`all_staff`, `restricted_hr`, etc.) is self-declared in the registry; production governance should integrate directly with IAM / database RBAC catalogs.
