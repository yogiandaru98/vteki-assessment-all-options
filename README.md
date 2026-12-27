# V-TEKI AI Solution Engineer Assessment 2027 — Four Vertical Slices

Monorepo with all four working, deterministic, zero-LLM vertical slices built on one uniform
structure (`Python 3.11+`, `FastAPI`, `SQLite`, `Jinja2`, `Pydantic v2`, `pytest`).
All data is synthetic (`seed=42`); no LLM, external API, API key, or cloud account is required.

| Folder | Option | Port | Core emphasis |
| :--- | :--- | :---: | :--- |
| `option-a/` | Fraud & Risk Intelligence | `8001` | Quarantine ingestion, 7 point-in-time features (zero leakage), `rule-v1.0` vs `iforest-v1.0`, honest label diagnostics |
| `option-b/` | Regulatory & Document Intelligence | `8002` | Exact-offset obligation extraction, retrieval-time SQL RBAC, prompt-injection quarantine, grounded Q&A |
| `option-c/` | Agentic Workforce Automation | `8003` | Mixed IDR parsing, explicit approval policy, human approval gate + separation of duties, bounded retries, two-layer idempotency |
| `option-d/` | Data Governance & Privacy Intelligence | `8004` | Profiling & PII discovery, structural NIK false-positive suppression, zero raw PII in DB/API/logs, DPO review & audit trail |

## Architecture Overview

Each option is a self-contained vertical slice with the same layout:

```text
option-x/
  models.py        Pydantic v2 schemas (validation + structured output)
  db.py            Parameterized SQLite schema/queries; DB path from env var
  service.py       Pure domain logic (no HTTP), unit-testable
  seed.py          Fixed-seed synthetic data generator + idempotent seeding
  app.py           FastAPI JSON API + Jinja2 server-rendered UI
  templates/       Minimal HTML pages
  tests/           pytest: normal + negative/challenge cases
  evidence/        representative_outputs.json, pytest_output.txt, sandbox_service_tests.txt
  README.md        Setup/run/test, assumptions, architecture, known limitations
```

Data flow: `seed.py` -> synthetic inputs (`data/`) -> ingestion/validation -> SQLite -> `service.py`
-> `app.py` API + UI. Request-time security boundaries live in the service/query layer (SQL access
filtering in B, approval + idempotency in C, aggregate-only findings in D).

## Shared Invariants

- **Deterministic & offline:** fixed seed 42; no external model calls or credentials anywhere.
- **Validation with explicit failure handling:** invalid input is quarantined (A), schema-rejected (B, C),
  or handled with uncertainty/confidence notes (B, D) — never silently dropped.
- **Security by design:** SQL-layer role filtering before retrieval (B), approval + separation of duties +
  idempotency keys (C), zero raw PII stored/emitted (D), and no unsupported compliance or accuracy claims.
- **Evidence over claims:** each option records real representative outputs and real test logs.

## Clean-Machine Setup

Check your Python first. On some Windows machines `python` resolves to an unrelated bundled Python
(e.g. LibreOffice's) or a Python older than 3.11. Use `py -3.12 -m venv .venv` or your own Python 3.11+
executable if `python --version` is not 3.11+.

```bash
# One command: checks layout only (fast, no tests)
python scripts/verify.py --check

# One command: seeds and runs pytest -v for all four options in isolated temp DBs
python scripts/verify.py
```

`scripts/verify.py` is stdlib-only, does not require an activated venv, and uses `.venv/Scripts/python.exe`
(Windows) or `.venv/bin/python` (Linux/macOS) when present, otherwise `sys.executable`.
Override with `python scripts/verify.py --python /path/to/python`.

### Run one option manually

```bash
cd option-a                      # or option-b, option-c, option-d
python -m venv .venv             # Windows alternative: py -3.12 -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows:     .venv\Scripts\activate
pip install -r requirements.txt

python seed.py
pytest -v
uvicorn app:app --reload --port 8001   # 8001=A, 8002=B, 8003=C, 8004=D
```

Open `http://127.0.0.1:<port>` for the UI and `/docs` for OpenAPI. Each option's `README.md` covers its
routes, explicit assumptions, and known limitations. `OPTION_C_MAX_RETRIES` (default 3) is read by
Option C only.

## Evidence

- Per option: `evidence/pytest_output.txt` (actual full pytest run), `evidence/representative_outputs.json`
  (representative API/service outputs), `evidence/sandbox_service_tests.txt` (historical sandbox service-layer log).
- Run `python scripts/verify.py` to reproduce seed + tests independently in temporary databases.
- Root docs: `docs/DecisionNote.md` / `docs/Andaru_Yogi_VTEKI_AISE_DecisionNote.pdf`,
  `docs/AINote.md` / `docs/Andaru_Yogi_VTEKI_AISE_AINote.pdf`,
  `docs/submission-email.md`, `docs/defense-briefs.md`, `docs/requirements-matrix.md`.

## How to Submit

Send ONE email to `hc@v-teki.com` with the exact subject:

```text
[AI Solution Engineer Assessment 2027] — Yogi Andaru
```

Include the repository link or ZIP, the Decision Note PDF, the AI Note PDF, and execution evidence.
See `docs/submission-email.md` for the draft. Do not send until the candidate has pushed the public
repository, inserted its URL, and personally re-run `python scripts/verify.py`. Never commit the two
confidential source PDFs (already ignored by `.gitignore`).

## Known Limitations (cross-option)

- SQLite single-writer storage is sized for a vertical slice, not concurrent production workloads.
- Local demo role/actor selection comes from request parameters; production must derive identity from
  verified SSO/JWT claims.
- Deterministic lexical/rule logic is intentionally simple: no synonym/embedding retrieval (B), no LLM
  extraction (B, C), and on-demand feature/scoring computation over SQLite (A).
- Option A scores are triage priority, not fraud proof or calibrated accuracy; legacy_blocked and
  post-dated reviewed_outcomes are never used as features or labels.
- Option D classifies heuristically and makes no compliance claims (no UU PDP/GDPR certification).
- Brief page-limit ambiguity: §3 says Decision Note max 4 pages, §§10/13 say max 6; the submitted note
  targets <= 4–5 pages and stays within 6.
