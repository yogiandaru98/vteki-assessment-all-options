# Requirements Matrix — Brief to Repo Evidence

Maps the official assessment brief (v2.0) minimum requirements, built-in challenge cases, common baseline
and deliverables to real files, tests and evidence in this repository.

## A. Fraud & Risk Intelligence (`option-a/`)

| Brief requirement | Implementation / evidence |
| :--- | :--- |
| 4 related tables + realistic imperfections + post-dated reviewed outcomes | `seed.py` generates `data/raw/{customers,devices,login_events,transactions,reviewed_outcomes}.csv` |
| 1. Validated ingestion, quarantine with reason | `service.py::ingest_raw_directory`, `quarantine_records` in `db.py`; `tests/test_service.py::test_idempotent_ingestion_and_quarantine_reasons` |
| 2. Persistent storage, re-run without double counting | `db.py` unique/PK constraints + `INSERT OR IGNORE`; same test + `evidence/representative_outputs.json::seed_and_ingest` |
| 3. >= 5 point-in-time features for as-of time | 7 features in `service.py::compute_point_in_time_features`; `test_temporal_leakage_is_strictly_prevented` |
| 4. Transparent 0-100 rule score + reason codes + method version | `service.py::score_rule_based` (`rule-v1.0`); `seed_and_ingest`/`top5_rule_queue` evidence |
| 5. Alternative ranking method compared with baseline | `score_isolation_forest` (`iforest-v1.0`); `test_alternative_isolation_forest_comparison_and_unknown_customer`; `method_comparison` evidence |
| 6. Service layer queue + customer detail | `app.py` (`/api/queue`, `/api/customers/{customer_id}`, `/api/evaluation`, `/api/quarantine`) |
| 7. Investigation UI | `templates/index.html`, `templates/customer.html` via `app.py` routes |
| 8. Tests: duplicates, missing identifiers, temporal leakage, unknown customer | `tests/test_service.py` and `tests/test_api.py::test_api_queue_customer_quarantine_and_ui` |
| 9. Execution evidence + honest label statement | `README.md` ("Explicit Assumptions & Honest Label Statement"); `evidence/representative_outputs.json::evaluation_and_label_diagnostics`; `evidence/pytest_output.txt` |
| Challenge: messy IDs, mixed timestamps, family devices, legacy_blocked, post-dated reviews | `test_messy_identifiers_and_mixed_timestamps_normalization`, `test_family_shared_devices_score_low_while_fraud_rings_and_ato_rank_top`, `test_legacy_blocked_flag_does_not_leak_into_scores`, plus reviewed-outcome exclusion regression test |

## B. Regulatory & Document Intelligence (`option-b/`)

| Brief requirement | Implementation / evidence |
| :--- | :--- |
| Synthetic corpus 4-6 docs, 3 access levels, 3 roles, adversarial doc | `seed.py` (`REG-FIN-01`, `REG-DATA-02`, `POL-INT-03`, `POL-RES-04`, `DOC-ADV-05`); `data/sample_documents.json` |
| 1. Ingestion + text extraction with stable section refs | `service.py::parse_document_sections`; `test_obligations_vs_permissions_guidance_and_exact_offsets` |
| 2. Structured obligation extraction + schema validation (modality, deadline, confidence) | `models.py::ExtractedObligation`/`ExtractorOutput`; `classify_modality`, `extract_deadline`; same test |
| 3. Persistence with exact source offsets | `db.py` (`documents`, `sections`, `obligations`); offset verification in `service.py::_verify_offsets_against_source` |
| 4. Grounded QA with citations | `service.py::answer_question`; `test_grounded_qa_and_unanswerable_question`; `evidence/representative_outputs.json::qa_scenarios` |
| 5. `insufficient_evidence` when unsupported | `answer_question`; service test + `tests/test_api.py::test_api_qa_authorization_and_injection_defense` |
| 6. Role-aware access control at retrieval time | SQL `WHERE d.access_level IN (...)` in `service.py`; `test_role_based_access_control_enforced_at_retrieval_time` |
| 7. Safe handling of adversarial doc and malformed/unavailable extractor output | `test_adversarial_prompt_injection_document_is_quarantined_and_never_leaks`, `test_malformed_and_unavailable_extractor_output_handled_safely`; `test_audit_log_does_not_leak_restricted_citations_to_viewer` |
| 8. Review UI (obligations + source text + QA role selector) | `templates/index.html`, `templates/document.html` via `app.py` routes |
| 9. Normal + negative tests (unauthorized retrieval, injection, unanswerable) | `tests/test_service.py`, `tests/test_api.py`; `evidence/pytest_output.txt` |
| Challenge: permission/guidance, deadline variants, unanswerable, viewer/restricted, injection, malformed output | Covered by the tests listed above and `seed_summary`/`role_document_visibility` evidence |

## C. Agentic Workforce Automation (`option-c/`)

| Brief requirement | Implementation / evidence |
| :--- | :--- |
| 15-25 requests (4 categories + ambiguous/malformed), mixed IDR, directory, policy, failing mock tools | `seed.py` (6 employees, 23 raw payloads), `data/sample_requests.json`, `WRITTEN_POLICY` and `tool_faults` in `service.py`/`db.py` |
| 1. Request intake with validation | `models.py`, `app.py::POST /api/requests`; `tests/test_api.py::test_api_malformed_input_returns_422` |
| 2. Classification + extraction | `service.py::parse_idr_amount`, `extract_request_fields`; `test_idr_amount_parser_mixed_formats` |
| 3. Workflow routing to approval policy | `service.py::evaluate_policy`; `test_high_value_invoice_requires_finance_approver_and_executes_once` |
| 4. Meaningful tool integration | `execute_request_tool` + `mock_tool_ledger` in `db.py`; `mock_tool_ledger_after_seed` evidence |
| 5. Persistent workflow state | `db.py` (`requests`, `tool_executions`, `audit_logs`); `test_api_end_to_end_approval_unauthorized_and_duplicate` |
| 6. Exception handling (tool failure, malformed input, unauthorized approval) | `test_tool_transient_failure_recovers_on_retry_and_timeout_exhaustion_is_retryable`, `test_ambiguous_request_and_unknown_requester_and_double_decision`, `test_self_approval_is_blocked` |
| 7. Human approval + who-may-approve checks | `process_approval_decision`; `test_high_value_invoice_requires_finance_approver_and_executes_once`, `test_self_approval_is_blocked` |
| 8. Idempotent execution | `requests.idempotency_key`, `execution_key` unique constraints; `test_duplicate_submission_is_idempotent` |
| 9. Monitoring UI + audit trail | `templates/index.html`, `templates/detail.html`; `audit_logs` via `service.py`; `/api/requests`, `/api/ledger` |
| 10. Normal + negative tests | `tests/test_service.py`, `tests/test_api.py`; `evidence/pytest_output.txt` |
| Challenge: tool failure, malformed, unauthorized approver, duplicate, skip-approval text, naive parse | Covered by tests above plus `test_policy_bypass_instruction_in_body_is_ignored_and_flagged`; `policy_bypass_challenge_detail` evidence |

## D. Data Governance & Privacy Intelligence (`option-d/`)

| Brief requirement | Implementation / evidence |
| :--- | :--- |
| 3-4 synthetic CSV sources, missing metadata, ambiguous/false-positive/uninformative columns | `seed.py` (`crm_customers.csv`, `hr_employees.csv`, `orders.csv`, `app_logs.csv` in `data/sources/`) |
| 1. Data source registration | `app.py::POST /api/sources`, `db.py::data_sources`; `seed_and_scan_summary` evidence |
| 2. Metadata discovery & profiling | `service.py::scan_source` + `column_profiles` (aggregates only) |
| 3. PII classification with confidence/uncertainty | `service.py::_classify_column`; `test_uninformative_column_names_and_ambiguous_freetext_detected` |
| 4. Sensitivity classification | `public`/`internal`/`confidential`/`restricted` in `findings` |
| 5. Basic policy evaluation | `_evaluate_source_policies`; `test_missing_metadata_and_access_policies_evaluated` |
| 6. Findings persisted without raw sensitive samples | `db.py` aggregate-only schema; `test_zero_raw_pii_leakage_in_db_api_and_logs`; `SafeRedactingFilter` |
| 7. Review & remediation interface | `service.py::review_finding`, `app.py` review routes, `templates/index.html`/`source.html` |
| 8. Audit trail of decisions | `db.py::review_audit_logs`; `test_review_remediation_workflow_and_audit_trail` |
| 9. Normal + negative tests incl. false positives and missing metadata | `tests/test_service.py`, `tests/test_api.py`; `evidence/pytest_output.txt` |
| Challenge: ambiguous free text, 16-digit non-NIK, missing metadata, uninformative column, no raw PII | `test_false_positive_16_digit_order_number_is_not_classified_as_nik`, tests above; `false_positive_suppression_orders_profile` evidence |

## Common Engineering Baseline (all options)

| Baseline item | Where it lives |
| :--- | :--- |
| Runnable app + functional UI | `option-*/app.py` + `option-*/templates/` (server-rendered Jinja2) |
| Backend API / service layer | `option-*/app.py` routes into pure `option-*/service.py` |
| Persistent storage | SQLite via `option-*/db.py`, DB path overridable with `OPTION_*_DB_PATH` |
| Input validation + explicit business logic | Pydantic v2 `option-*/models.py`, review actions, policy functions |
| Structured outputs | Pydantic-typed responses + JSON APIs + `evidence/representative_outputs.json` |
| Meaningful failure handling | Quarantine (A), extractor failure status/no existence oracle (B), retries + reject/unauthorized handling (C), missing metadata/uncertainty (D) |
| Basic security controls | SQL-layer RBAC (B), prompt-injection quarantine (B, C), injection-safe audit views, zero raw PII (D), parameterized SQL everywhere, no secrets |
| Automated normal + negative tests | `option-*/tests/test_service.py` + `option-*/tests/test_api.py`, executed in `evidence/pytest_output.txt` |
| Reproducible setup, sample data/outputs, known limitations | root `README.md`, each `option-*/README.md`, `option-*/seed.py`, `option-*/data/`, `option-*/evidence/` |
| AI-tool disclosure | `docs/AINote.md` / `docs/Andaru_Yogi_VTEKI_AISE_AINote.pdf` | Filled with Gemini + Orca/omp tool disclosure, review method, estimate basis, and explicit pre-submission re-run note |

## Deliverables (§10, §13)

| Deliverable | Path | Constraint |
| :--- | :--- | :--- |
| Working repository (option-a..d) | `option-a/` … `option-d/`, root `README.md`, `.env.example`, `.gitignore` | One repo, synthetic data only, no secrets |
| Execution evidence | `option-*/evidence/representative_outputs.json`, `pytest_output.txt`, `sandbox_service_tests.txt` | Real outputs; not screenshots |
| Technical Decision Note | `docs/DecisionNote.md`, `docs/Andaru_Yogi_VTEKI_AISE_DecisionNote.pdf` | Max 6 pages (brief §3 says 4; note targets 4-5) |
| AI Assistance & Ownership Note | `docs/AINote.md`, `docs/Andaru_Yogi_VTEKI_AISE_AINote.pdf` | Max 1 page; completed with Gemini + Orca/omp disclosure, review method, estimate basis, and candidate's local verification run |
| Submission email draft | `docs/submission-email.md` | To hc@v-teki.com; exact em-dash subject; not sent |
| Defense briefs / matrix | `docs/defense-briefs.md`, `docs/requirements-matrix.md` | Preparation aids |
| One-command verification | `scripts/verify.py` (`--check` or full temp-DB run) | Stdlib only, no active venv required |
| Shared env template | `.env.example` | `OPTION_A/B/C/D_DB_PATH`, `OPTION_C_MAX_RETRIES` |
| Revised prompt | `REVISED_PROMPT.md` | Copy-paste workflow prompt |
