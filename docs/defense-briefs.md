# Stage 3 Mini Defense Briefs

Practical preparation notes per option for the 60-minute live defense: demo, fundamentals (no AI), live
debugging (no AI), requirement change (AI allowed), reflection. File paths reference the real repo.

## Option A — Fraud & Risk Intelligence (`option-a/`)

- **3 invariants**
  1. Strict point-in-time cutoff: every event query in `service.py::compute_point_in_time_features` and
     customer detail uses `<= as_of`; events after `as_of` never change scores.
  2. Zero label leakage: `legacy_blocked` and `reviewed_outcomes` are never read by features or either
     scorer (`rule-v1.0`, `iforest-v1.0`).
  3. Quarantine + idempotency: bad rows land in `quarantine_records` with a reason; re-ingest does not
     duplicate clean or quarantined rows (`INSERT OR IGNORE`, unique `row_hash`).
- **2 likely injected-bug hotspots**
  1. Timestamp normalization/comparison (`parse_timestamp` -> UTC ISO-8601 string, then SQL `<= as_of`);
     a leaked DD/MM/YYYY format breaks lexical comparison.
  2. Window boundaries (exclusive lower bound vs inclusive `as_of`) and ordering of failed login before
     high purchase in `compute_point_in_time_features`.
- **2 clean requirement-change locations**
  1. Add a feature: field in `models.py::PointInTimeFeatures`, compute in `compute_point_in_time_features`,
     feed both `score_rule_based` and the IsolationForest matrix.
  2. Change weights/thresholds: `score_rule_based` and bump `RULE_METHOD_VERSION`.
- **Trade-off summary.** On-demand SQLite point-in-time features + transparent rule baseline + unsupervised
  IsolationForest instead of streaming/GNN/supervised ML; honest that labels cannot support accuracy claims.
  Production: materialized snapshots/feature store + random-audit labels.

## Option B — Regulatory & Document Intelligence (`option-b/`)

- **3 invariants**
  1. Retrieval-time RBAC: `WHERE d.access_level IN (...)` runs in SQLite before ranking; unauthorized
     requests return `insufficient_evidence` with no existence oracle.
  2. Exact traceability: `content[start_offset:end_offset] == exact_wording` is verified before persistence
     and on citations.
  3. Untrusted document = data: injection clauses are flagged/quarantined and excluded from obligations
     and Q&A context.
- **2 likely injected-bug hotspots**
  1. Modality detection order in `classify_modality` (`must not`/`shall not` checked before `must`/`shall`).
  2. Grounding threshold in `answer_question` (too loose -> false answers; too strict -> false
     `insufficient_evidence`) and the role filter in Q&A audit queries.
- **2 clean requirement-change locations**
  1. New role/access level: `ROLE_ALLOWED_LEVELS` in `service.py` + `RoleType` in `models.py`.
  2. Swap extractor: pass a validated function to `ingest_document(..., extractor_fn=...)`; keep schema
     and offset verification unchanged.
- **Trade-off summary.** Deterministic lexical IDF retrieval + rule extraction over LLM/vector DB for exact
  citations and injection resistance; limitation is paraphrase recall. Production: JWT/IdP roles + hybrid
  retrieval filtered by access metadata.

## Option C — Agentic Workforce Automation (`option-c/`)

- **3 invariants**
  1. Untrusted request text is data: `evaluate_policy` alone decides routing; bypass phrases are flagged and
     audited but never change the required approval.
  2. Approval guard: `process_approval_decision` checks pending state, directory role, and no self-approval;
     `execute_request_tool` refuses consequential actions without `approved_by`. Reject sets
     `approved_by = NULL` and never executes.
  3. Two-layer idempotency: `requests.idempotency_key` unique at intake; `execution_key` unique in
     `tool_executions` and `mock_tool_ledger` guarantees at-most-once execution.
- **2 likely injected-bug hotspots**
  1. `parse_idr_amount` (thousand vs decimal separators, trailing `.`/`,` and `\b` boundaries).
  2. Order of ledger check vs fault consumption in mock tool invocation, and retry authorization
     (`retry_failed_request` role + approval checks).
- **2 clean requirement-change locations**
  1. Policy threshold/role change: `WRITTEN_POLICY` + `evaluate_policy` in `service.py`.
  2. New tool/category: extend extraction/classification and add mock handler behind the existing tool call.
- **Trade-off summary.** Deterministic state machine + SQLite over LLM agents/workflow platforms for
  predictable approvals and audit; production: PostgreSQL row locks + worker queue retries + SSO identity.

## Option D — Data Governance & Privacy Intelligence (`option-d/`)

- **3 invariants**
  1. Zero raw PII persistence/logging: only aggregate stats, hit ratios, confidence and audit metadata are
     stored; `SafeRedactingFilter` scrubs logs; tests assert no raw values in DB/API/logs/evidence.
  2. Structural NIK validation: `is_valid_nik_structure` uses BPS province code + valid DDMMYY (+40 female)
     so 16-digit order numbers are suppressed as false positives.
  3. Rescan preservation and review audit: re-scan updates statistics without overwriting human status;
     every review decision appends to `review_audit_logs` and marking false positive re-evaluates policies.
- **2 likely injected-bug hotspots**
  1. `_classify_column` branch ordering (phone vs 16-digit NIK/order patterns) and confidence thresholds.
  2. Upsert logic in `scan_source` that must update metrics while preserving review status/assignee.
- **2 clean requirement-change locations**
  1. New PII type: regex + validator in `service.py` and a branch in `_classify_column`.
  2. New policy rule: add an evaluation block in `_evaluate_source_policies`.
- **Trade-off summary.** Deterministic structural/aggregate profiling instead of sending samples to an LLM,
  keeping sensitive values on-machine; limitation is heuristic recall. Production: warehouse-side SQL
  profiling and IAM-derived access scopes.
