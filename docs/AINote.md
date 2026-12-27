# AI Assistance & Ownership Note

**Candidate:** Yogi Andaru — AI Solution Engineer Assessment 2027

## Tools used

- **Google Gemini (chat)** — initial prompt/workflow design, architecture review, and gap analysis.
- **Orca/omp AI coding assistant** (with workflow subagents for exploration, architecture, implementation, review, and verification) — repository audit, code hardening, tests, evidence capture, documentation, and PDF generation.
- **Local tooling** — Python 3.12, FastAPI, SQLite, pytest, pandoc/XeLaTeX.

## What AI generated vs. what I designed

- **My design decisions:** the zero-LLM deterministic architecture; the uniform four-option layout; the synthetic datasets and challenge cases per option (post-dated `reviewed_outcomes` in A, role matrix and adversarial document in B, written approval policy and mixed-format IDR cases in C, aggregate-only findings in D); the decision to cap scores as triage priority and make no compliance claims; and the security invariants (quarantine, retrieval-time RBAC, approval/idempotency, zero raw PII).
- **AI-generated work:** drafts and later drafts of the modules (`models.py`, `db.py`, `service.py`, `seed.py`, `app.py`, templates), tests, READMEs, evidence scripts, and document drafts, which I reviewed and had corrected as recorded below.

## How I reviewed generated code

- Reviewed the service/DB/API layers, tests, READMEs, and captured outputs for all four options.
- Checked each option's invariants explicitly: temporal cutoff and label non-leakage (A); retrieval-time SQL RBAC, exact offsets, and injection quarantine (B); approval/idempotency/retry authorization (C); zero raw PII in DB/API/logs and structural NIK validation (D).
- The AI coding assistant executed `python seed.py`, `pytest -v`, and `python scripts/verify.py` during development; actual full-suite logs are saved in each `option-*/evidence/pytest_output.txt` (A 8, B 12, C 12, D 7 passed). I then personally ran `python scripts/verify.py --check` and `python scripts/verify.py` in a separate PowerShell session before submission: CHECK OK and A 8 / B 12 / C 12 / D 7 passed.

## One AI suggestion I rejected or corrected

- Rejected the naive `\d{16}` regex for Indonesian NIK in Option D: it misclassified 16-digit order numbers. Replaced it with structural NIK validation (BPS province code, regency/district bounds, valid DDMMYY birth date with female +40 rule) so `order_number` is recorded as a suppressed false positive.
- Also rejected using `legacy_blocked` as a training label in Option A, because it would reproduce the old rule instead of producing an independent ranking.

## One issue I resolved

- Option B: fixed prompt-injection handling and an audit-log side-channel where a viewer could see restricted document codes in Q&A audit history; audit logs are now filtered by role, injection clauses are quarantined and never cited, and obligations with unverified offsets are not persisted. Option C: fixed mixed-format IDR parsing edge cases and tightened reject/retry authorization with audit logging.

## Remaining uncertainties

- Deterministic lexical/rule logic is simple and may miss paraphrases or new PII formats.
- Demo role/actor selection is not authenticated; production needs SSO/JWT claims and IAM integration.
- Option A score quality cannot be calibrated without unbiased labels; Option D classifications are heuristic and need DPO validation.

## Actual time spent per option

- **Time basis:** no separate stopwatch log was kept; values below are focused-effort estimates derived from the repository timeline (files first created 08:51 WIB, final verification 21:09 WIB on 27 Dec 2026; elapsed span includes breaks and parallel AI assistance).
- Option A — Fraud & Risk: ~3 h
- Option B — Regulatory & Document: ~3 h
- Option C — Agentic Workforce: ~3 h
- Option D — Data Governance & Privacy: ~3 h
- Integration, evidence, and documentation: ~2 h
- **Total: ~14 h focused effort** (no inflated time reported; brief's 16–20 h is a planning range, not a target).
