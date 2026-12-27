# Option B — Regulatory & Document Intelligence

Deterministic obligation extraction register and role-aware grounded Q&A system with exact character-offset traceability, SQL-layer authorization, prompt-injection quarantine, and schema-validated failure handling.

## Quickstart (Clean Machine)

```bash
cd option-b
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows: .venv\Scripts\activate
pip install -r requirements.txt

# 1. Generate deterministic synthetic corpus (seed=42) into SQLite
python seed.py

# 2. Run automated tests (normal + negative/challenge cases)
pytest -v

# 3. Start application + review UI
uvicorn app:app --reload --port 8002
```

Open `http://127.0.0.1:8002` for the compliance review UI, or `http://127.0.0.1:8002/docs` for interactive OpenAPI docs.

## Architecture Overview

- `models.py` — Pydantic v2 schemas (`DocumentIngest`, `ExtractedObligation`, `ExtractorOutput`, `QuestionRequest`, `Citation`, `QAResponse`) with offset bounds validation.
- `db.py` — SQLite schema (`documents`, `sections`, `obligations`, `qa_audit_logs`) using parameterized SQL.
- `service.py` — Pure business logic:
  - `parse_document_sections`: extracts numbered clauses with exact character offsets (`content[start:end] == wording`).
  - `classify_modality`: separates mandatory `obligation` (`must`/`shall`) and `prohibition` (`must not`/`shall not`) from `permission` (`may`) and `guidance` (`should`).
  - `extract_deadline`: normalizes varied regulatory deadlines (hours, business days, calendar days, monthly day, annual date, retention years, immediate).
  - `ingest_document`: validates extractor output through `ExtractorOutput` + source-slice verification; degrades safely on malformed/unavailable extractor output without persisting corrupt obligations.
  - `answer_question`: enforces `WHERE d.access_level IN (...)` inside SQLite BEFORE ranking/answering, quarantines prompt-injection clauses, ranks with deterministic IDF-weighted lexical overlap, and returns `"insufficient_evidence"` when unsupported.
- `app.py` + `templates/` — FastAPI endpoints + Jinja2 review UI (role switcher, offset-highlighted obligation register, document inspection, grounded Q&A). Table initialization runs through a FastAPI `lifespan` context manager (no deprecated `on_event`), preserving the `OPTION_B_DB_PATH` environment override and idempotent `init_db`.
- `seed.py` — Fixed-seed (`42`) generator creating 5 fictional documents (`public`, `internal`, `restricted`, plus 1 adversarial document).

## Explicit Assumptions

1. **Deterministic over LLM & Vector DB:** Solved 100% deterministically (no LLM, no external API, no vector DB) so citations are exact substrings, access control cannot be bypassed by prompt injection, and execution is reproducible offline. `ingest_document(..., extractor_fn=...)` isolates the extraction boundary so an optional LLM extractor can be swapped in behind identical Pydantic + offset verification.
2. **Role Access Matrix:**
   - `viewer` -> `public`
   - `analyst` -> `public`, `internal`
   - `compliance_officer` -> `public`, `internal`, `restricted`
3. **No Existence Oracle:** When a `viewer` asks about a `restricted` policy, the system responds `"insufficient_evidence"` (identical to an unanswerable question) rather than revealing that a restricted document exists.
4. **No Compliance Claims:** Extracted obligations and grounded Q&A assist human compliance reviewers; the application makes no claim of legal or regulatory compliance.
5. **Prompt-Injection Handling:** Injection patterns inside numbered clauses exclude that clause from obligations and Q&A. Prompt-injection prose outside numbered clauses flags the document (`injection_flagged`) and is recorded in the document detail view as untrusted data, but unnumbered prose is never indexed as a retrievable `sections` row, so Q&A can only retrieve and cite safe numbered clauses. Since the schema has no document-level quarantine column beyond the flag, the whole document is not hidden; its safe numbered clauses remain retrievable and the raw prose stays visible only to roles authorized for that document.

## Verification Evidence

Run `pytest -v` from `option-b/` using the repository virtualenv; the actual full run output (all `tests/test_api.py` and `tests/test_service.py` tests) is saved in `evidence/pytest_output.txt`. `evidence/representative_outputs.json` and `evidence/sandbox_service_tests.txt` are earlier sandbox-era snapshots retained for provenance.

## Known Limitations

- Lexical IDF retrieval handles exact terminology well but will miss pure paraphrases/synonyms without a synonym table or dense retriever.
- Section parsing assumes line-anchored numbered clauses (`1.1 ...`, `Section 2.1 ...`); unstructured prose or scanned PDFs would require a dedicated layout/OCR ingestion pipeline.
- Role selection is passed via query/request payload for local demo/testing; production deployments must derive caller roles strictly from verified IdP/JWT claims. Similarly, `POST /api/documents` ingestion has no authentication in this local demo, so production must restrict ingestion to authorized compliance staff/IdP claims.
