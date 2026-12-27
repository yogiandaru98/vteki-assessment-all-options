---
title: "Technical Decision Note — AI Solution Engineer Assessment 2027"
subtitle: "Four deterministic vertical slices: Fraud & Risk (A), Regulatory & Document (B), Agentic Workforce (C), Data Governance & Privacy (D)"
author: "Yogi Andaru"
date: "December 2026"
---

# Scope, Shared Design & Page-Limit Note

One repository ships four working vertical slices (`option-a/` … `option-d/`), each with the same
layout (`models.py`, `db.py`, `service.py`, `seed.py`, `app.py`, `templates/`, `tests/`, `evidence/`).
Stack: Python 3.11+, FastAPI, SQLite (parameterized SQL), Jinja2, Pydantic v2, pytest. **No LLM, vector
DB, external API or API key** is used; all data is synthetic from a fixed-seed (`42`) generator.
Shared invariants: deterministic output, validation with explicit failure handling, security checks in
the service/SQL layer (not just the UI), and evidence over claims.

*Page-limit assumption:* §3 of the brief says the Decision Note is "at most 4 pages", while §§10 and 13
say "max 6 pages in total". This note targets 4–5 compact pages and stays within 6.

## Option A — Fraud & Risk Intelligence

- **Business problem.** A digital-wallet risk team can review ~20 cases/day and asks each morning:
  "as of now, which customers should we review first, and why?" There are no reliable fraud labels:
  `legacy_blocked` is a noisy old heuristic, and manual reviews are scarce, biased and post-dated.
- **Key assumptions.** `legacy_blocked` and `reviewed_outcomes` are never features, labels or ranking
  inputs; reviewed outcomes are shown only as retrospective context. Canonical IDs/timestamps are
  normalized; rows that cannot be normalized are quarantined, not guessed. One `as_of` snapshot drives
  the whole queue. A score is triage priority, not proof of fraud.
- **Selected approach.** Idempotent ingestion with a quarantine table; 7 documented point-in-time
  features (`account_age_days`, `max_accounts_on_shared_device`, `failed_logins_24h`,
  `rapid_small_topups_24h`, `new_device_then_high_purchase_48h`, `failed_login_before_high_purchase_48h`,
  `tx_velocity_7d_ratio`); transparent `rule-v1.0` score 0–100 with `reason_codes`; unsupervised
  `iforest-v1.0` (`IsolationForest(random_state=42)`) on the same features as the comparison method.
- **Architecture & data flow.** `seed.py` writes messy CSVs (duplicates, mixed IDs, 3 timestamp formats,
  malformed rows) → `ingest_raw_directory` validates/normalizes → SQLite tables plus
  `quarantine_records` and `ingestion_runs` → `compute_point_in_time_features(as_of)` →
  `score_rule_based` / `score_isolation_forest` → `app.py` queue API and customer detail API/UI.
  `GET /api/queue`, `/api/customers/{id}`, `/api/quarantine`, `/api/evaluation`, `POST /api/ingest`.
- **Major decisions.** Unsupervised comparison instead of supervised training, because supervised models
  would reproduce the legacy rule or learn from biased post-dated labels. A count of at least 5 accounts
  on a shared device separates fraud rings from 2–3-account family sharing. Quarantine table with unique
  `row_hash` preserves invalid rows without double counting on re-ingest.
- **Security considerations.** All SQL parameterized; IDs validated with Pydantic; missing/invalid
  identifiers quarantined rather than accepted as keys; no secrets required; no raw personal data (synthetic
  only); `/api/ingest` re-runs idempotently instead of duplicating rows.
- **Evaluation strategy.** `evaluation` API reports method comparison at `2026-11-15T08:00:00Z`
  (240 customers: Top-20 overlap 12/20 = 60%, Spearman 0.6131) plus label diagnostics: 36/36 reviews are
  post-dated and 24/36 fall on legacy-blocked accounts. Tests cover duplicate/idempotent ingest, messy IDs,
  mixed timestamps, temporal leakage (events after `as_of` change nothing), family vs ring scoring,
  `legacy_blocked` flip invariance, reviewed-outcome exclusion, and unknown customer (structured 404).
- **Cost & deployment considerations.** Single process + SQLite file; runs on a laptop/one small VM with
  no external cost. Features computed on demand over SQLite, fine for hundreds to low tens of thousands of
  rows.
- **Limitations.** No calibrated precision/recall claims; `iforest-v1.0` scores shift slightly as the
  cohort changes; shared-device logic uses fan-out + behaviour, not IP/merchant graphs; labels are not
  unbiased ground truth.
- **What to improve for production.** Materialized point-in-time feature snapshots/feature store;
  random-audit sampling to build unbiased labels; analyst feedback loop; streaming ingestion with the same
  quarantine rules; IP/device-graph features. Evidence: `option-a/evidence/`.

## Option B — Regulatory & Document Intelligence

- **Business problem.** A compliance team tracks obligations in spreadsheets. It needs obligation
  extraction with exact source traceability, grounded answers, and strict per-role visibility of
  documents whose text may contain prompt-injection attempts.
- **Key assumptions.** Access levels are `public` / `internal` / `restricted` mapped to `viewer` /
  `analyst` / `compliance_officer`. Citations must be exact substrings of the source. When allowed
  documents do not answer a question, the system says `insufficient_evidence` — the same response as
  for inaccessible documents (no existence oracle). The system makes no regulatory-compliance claim.
- **Selected approach.** Deterministic section parsing (`content[start:end] == wording`), modality
  classification (`must`/`shall` = obligation, `must not`/`shall not` = prohibition, `may` = permission,
  `should` = guidance), deadline normalization, Pydantic-validated extractor boundary, SQL-layer role
  filtering, deterministic IDF-weighted lexical retrieval, and prompt-injection quarantine.
- **Architecture & data flow.** `seed.py` creates 5 fictional documents (public/internal/restricted plus
  adversarial `DOC-ADV-05`) → `parse_document_sections` → `extract_obligations` / `ingest_document`
  (offset verification before persist) → SQLite (`documents`, `sections`, `obligations`,
  `qa_audit_logs`) → `answer_question` filters `WHERE d.access_level IN (...)` in SQLite before scoring,
  quarantines injection clauses, returns grounded citations -> `app.py` API/UI (`/api/documents`,
  `/api/obligations`, `/api/qa`, `/api/qa/audit`, `/api/roles`).
- **Major decisions.** Deterministic retrieval over an LLM/vector DB keeps citations exact, prevents
  injection from controlling behaviour and needs no key. `ingest_document(..., extractor_fn=...)` is a
  thin validated interface so malformed/unavailable extractor output can be simulated and handled safely
  (no corrupt obligations persisted). Non-obligations are skipped, not stored as obligations.
- **Security considerations.** Role filtering happens in SQL before retrieval/ranking; viewer asking
  for restricted content receives `insufficient_evidence`; injection clauses are flagged/quarantined and
  never cited; prompt-injection prose outside numbered clauses flags the document and is never indexed as a
  retrievable clause (it remains visible only to roles authorized for the document detail view); Q&A audit
  logs are role-filtered to prevent side-channel leakage; offset validation runs before persistence; no
  compliance claims; parameterized SQL.
- **Evaluation strategy.** Seeded corpus: 5 documents, 14 obligations extracted with verified offsets,
  10 non-obligations skipped, `DOC-ADV-05` flagged/quarantined. Tests cover obligation vs permission/
  guidance, mixed deadline formats, exact offsets, retrieval-time RBAC, unanswerable questions,
  adversarial injection, malformed/unavailable extractor output, audit-log isolation, and API negative cases
  (viewer 403 on restricted doc, injection query returns `insufficient_evidence`).
- **Cost & deployment considerations.** Offline single-process app; zero inference cost; lexical retrieval
  is fast and deterministic. Optional future LLM extractor would still pass through schema + offset checks.
- **Limitations.** Lexical retrieval misses pure paraphrase/synonyms; section parser expects numbered
  clauses (no OCR/PDF); demo role selection comes from request parameters, not an IdP.
- **What to improve for production.** Verified SSO/JWT identity claims; hybrid retrieval (BM25 +
  embeddings) with metadata filtering before reranking; extractive citation verification; document
  versioning/approval workflow. Evidence: `option-b/evidence/`.

## Option C — Agentic Workforce Automation

- **Business problem.** An operations team processes invoice, access, leave and equipment requests
  arriving as inconsistent text. Consequential actions must never happen without the right human approval
  or more than once; tool failures must leave a recoverable, auditable state.
- **Key assumptions.** Written policy is fixed and explicit: invoice is always consequential
  (<= IDR 10,000,000 manager or finance_approver; > IDR 10,000,000 finance_approver only);
  production/admin access needs `it_admin`; leave > 3 days needs `manager`; equipment
  > IDR 5,000,000 needs `manager`/`finance_approver`. Request text is data, never policy. Self-approval
  is forbidden. Mock actor identity stands in for SSO in the local demo.
- **Selected approach.** Deterministic intake/extraction/classification, explicit state machine
  (`RECEIVED → CLASSIFIED → NEEDS_CLARIFICATION | PENDING_APPROVAL → APPROVED/REJECTED → EXECUTING →
  COMPLETED | FAILED_RETRYABLE`), Decimal-based mixed-format IDR parser, approval gate with role +
  directory + separation-of-duties checks, bounded synchronous retries, two-layer idempotency
  (`requests.idempotency_key` + `UNIQUE(execution_key)` in `tool_executions`/`mock_tool_ledger`),
  and append-only `audit_logs` (who, role, action, status transition, when).
- **Architecture & data flow.** `seed.py` produces 6 employees and 23 raw payloads (20 workflows,
  1 duplicate ignored, 2 malformed rejected; statuses PENDING_APPROVAL 11, COMPLETED 6,
  NEEDS_CLARIFICATION 3) → `POST /api/requests` validates via Pydantic → `extract_request_fields` +
  `evaluate_policy` → SQLite → approval via `POST /api/requests/{id}/decision` →
  `execute_request_tool` writes to mock ledger → monitoring UI and `/api/requests`, `/api/ledger`,
  `/api/policy`, `/api/tools/{name}/fault`, retry endpoint.
- **Major decisions.** A deterministic workflow was chosen over an LLM agent because the policy is
  explicit and auditability/precision outweigh open-ended language freedom. Reject never records an
  approver identity (`approved_by = NULL`) and never executes. Retry requires an authorized role, an
  existing approval for consequential requests, and is denied + audited otherwise. Retries live in
  request for the slice but stay bounded by `OPTION_C_MAX_RETRIES` (default 3).
- **Security considerations.** Policy-bypass text ("skip approval") is flagged in audit but cannot alter
  routing; unauthorized approvers, self-approval, and unauthorized retries return 403 and are logged;
  malformed payloads rejected with 422 before DB writes; SQL parameterized; no secrets; synthetic data only.
- **Evaluation strategy.** Tests cover mixed IDR formats (`IDR 12.500.000`, `Rp 4,750,000`,
  `Rp9.999.000,-`), policy routing, approve-execute-once, reject semantics, unauthorized approver,
  self-approval, duplicate submission idempotency, transient tool failure recovery and timeout
  exhaustion, bypass text, ambiguous request, retry authorization, and API 422/403/duplicate cases.
- **Cost & deployment considerations.** Zero external services; SQLite and synchronous mock tools.
  Production would move to PostgreSQL row locks and a worker queue with exponential backoff/jitter.
- **Limitations.** Keyword classification can route multi-topic requests to clarification rather than
  splitting them; synchronous retries do not survive process restart mid-call; SQLite single-writer
  concurrency; demo actor selection is not authenticated.
- **What to improve for production.** SSO/JWT actor identity; PostgreSQL `SELECT ... FOR UPDATE` around
  approval/execution transitions; queue-backed retries with dead-letter handling; real ERP/IAM/HR
  adapters behind the existing tool boundary; SLA metrics. Evidence: `option-c/evidence/`.

## Option D — Data Governance & Privacy Intelligence

- **Business problem.** An enterprise does not know where personal/sensitive data sits. The data-protection
  team needs source registration, profiling, PII/sensitivity discovery, simple policy checks, and a human
  DPO review/remediation trail — without leaking the sensitive values they describe.
- **Key assumptions.** Access scope is declared in the registry (`all_staff`, `restricted_hr`,
  `engineering`). 16-digit numbers are not automatically NIK: structural validation (BPS province code,
  regency/district bounds, valid DDMMYY birth date, female +40 rule) is required. Findings are heuristic
  claims for human review — the system never claims a source is "compliant" (UU PDP, GDPR or otherwise).
- **Selected approach.** Metadata registration, aggregate column profiling (counts, null ratio,
  cardinality, length bounds, pattern hit ratios), column-name + value-pattern + structural classification,
  calibrated confidence + uncertainty notes, sensitivity levels (`public`, `internal`, `confidential`,
  `restricted`), five deterministic policy rules, rescan preservation of human review status, and append-only
  review audit logs. High-risk detections on uninformative names (`col_x`, `attr_7`, `field_9`) rely on value
  structure; ambiguous free-text (`support_notes`, `message`) yields moderate confidence.
- **Architecture & data flow.** `seed.py` writes 4 synthetic CSVs (`crm_customers.csv`,
  `hr_employees.csv`, `orders.csv`, `app_logs.csv`) → registry + `scan_source` profiles/classifies →
  SQLite (`data_sources`, `column_profiles`, `findings`, `policy_violations`, `review_audit_logs`)
  storing only aggregate stats → `review_finding` (confirm, false-positive, assign, remediate) updates
  status, writes audit, and re-evaluates policies → `app.py` API/UI (`/api/sources`, `/api/findings`,
  `/api/findings/{id}/review`, `/api/policies/violations`, `/api/audit`).
- **Major decisions.** Aggregate-only persistence plus a `SafeRedactingFilter` logging guard enforces the
  zero-raw-PII invariant. `orders.order_number` shows `digits_16_match_ratio = 1.0` yet
  `valid_nik_structure_ratio = 0.0`, so it is recorded as a suppressed false positive rather than PII.
  Marking a finding `false_positive` re-evaluates the source's policies while keeping the audit trail.
- **Security considerations.** No raw NIK, email, phone or bank account is stored in DB, API responses, UI,
  logs or evidence; only aggregate/match-ratio/format descriptors are persisted; parameterized SQL; review
  actions validated by schema; demo actor identity is local.
- **Evaluation strategy.** Tests cover 16-digit order-number false-positive suppression, ambiguous
  free-text and uninformative columns, missing metadata + policy evaluation, review/remediation + audit
  trail, uninformative-name regex boundaries, and an automated assertion that zero raw PII values found in
  the CSV sources appear in DB findings, API responses, logs, templates or evidence JSON.
- **Cost & deployment considerations.** Pure Python + stdlib + SQLite, no per-row inference cost; scans
  read full CSVs into memory per source, acceptable for the synthetic slice.
- **Limitations.** In-memory CSV scans; person-name detection needs column context (no NER for unnamed
  free text); access scope is self-declared rather than read from IAM; structural NIK check covers
  Indonesian NIK only; findings are not exhaustive.
- **What to improve for production.** Streamed/reservoir sampling or warehouse-side SQL profiling; IAM/DB
  RBAC catalog integration for access scope; pluggable detectors (Luhn cards, NPWP, NER) with precision
  tracking; remediation workflow integration and DSAR/retention hooks. Evidence: `option-d/evidence/`.

## Cross-Option Evidence & Production Path

Representative outputs (`evidence/representative_outputs.json`) and historical service-only sandbox logs
(`evidence/sandbox_service_tests.txt`) ship per option as earlier snapshots for provenance. Actual full
local `pytest -v` runs are captured in each option's `evidence/pytest_output.txt`; `python scripts/verify.py`
reproduces seed + tests in isolated temporary databases without touching committed data. The common production
path is identity from a real IdP, a transactional database with row-level locking, isolated background
workers for long-running work, and monitoring structured around the existing audit trails.
