# Option A — Fraud & Risk Intelligence

Lightweight point-in-time fraud-risk investigation application for a risk-operations team (~20 manual reviews/day). Prioritizes suspicious customers without relying on unreliable `legacy_blocked` flags or scarce post-dated review labels.

## Quickstart (Clean Machine)

```bash
cd option-a
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows: .venv\Scripts\activate
pip install -r requirements.txt

# 1. Generate messy synthetic CSVs (seed=42) and run idempotent ingestion into SQLite
python seed.py

# 2. Run automated tests (duplicates, quarantine, temporal leakage, unknown customer, family devices)
pytest -v

# 3. Start application + investigation UI
uvicorn app:app --reload --port 8001
```

Open `http://127.0.0.1:8001` for the investigation queue UI, or `http://127.0.0.1:8001/docs` for interactive OpenAPI docs.

## Architecture Overview

- `models.py` — Pydantic v2 schemas for point-in-time feature vectors, rule reason contributions, queue comparison, and ingestion summaries.
- `db.py` — SQLite tables (`customers`, `devices`, `login_events`, `transactions`, `reviewed_outcomes`, `quarantine_records`, `ingestion_runs`) with primary/unique constraints enforcing idempotency.
- `service.py` — Pure data-quality, feature-engineering, and scoring logic:
  - `ingest_raw_directory`: normalizes messy IDs (`cust_12` -> `CUST-0012`) and mixed timestamps (ISO-8601, `DD/MM/YYYY HH:MM:SS`, `YYYY/MM/DD HH:MM:SS`), skips duplicates via `INSERT OR IGNORE`, and persists invalid rows in `quarantine_records` with explicit reasons.
  - `compute_point_in_time_features`: computes 7 documented features strictly `<= as_of` (`account_age_days`, `max_accounts_on_shared_device`, `failed_logins_24h`, `rapid_small_topups_24h`, `new_device_then_high_purchase_48h`, `failed_login_before_high_purchase_48h`, `tx_velocity_7d_ratio`).
  - `score_rule_based` (`rule-v1.0`): transparent 0–100 score with `reason_codes`, designed to keep legitimate 2–3 account family-shared devices low-risk while elevating >=5 account rings and takeover velocity patterns.
  - `score_isolation_forest` (`iforest-v1.0`): unsupervised `IsolationForest(random_state=42)` fitted on the exact same point-in-time features (zero labels) for side-by-side ranking comparison (Top-20 overlap & Spearman rank correlation).
- `app.py` + `templates/` — FastAPI API and Jinja2 investigation UI (queue, `as_of` selector, method switcher, customer detail evidence, quarantine breakdown). Table initialization runs through a FastAPI `lifespan` context manager (no deprecated `on_event`), preserving the `OPTION_A_DB_PATH` environment override and idempotent `init_db`.
- `seed.py` — Fixed-seed (`42`) generator producing 2 months of synthetic wallet activity across 240 customers plus deliberate imperfections and post-dated `reviewed_outcomes.csv`.

## Explicit Assumptions & Honest Label Statement

1. **What the Score Can Claim:** Relative triage priority of customers exhibiting high-risk behavioral signals as of `as_of`, backed by inspectable point-in-time evidence.
2. **What the Score Cannot Claim:** Proof of fraud or calibrated population-wide fraud precision/recall. `legacy_blocked` is a noisy historical heuristic (with false positives on family-shared devices and false negatives on novel fraud rings), and `reviewed_outcomes` are scarce (~36 cases), selection-biased toward legacy-blocked accounts, and **post-dated** after `2026-11-15`. Neither field is used in feature generation or scoring.
3. **Why Unsupervised Comparison:** `IsolationForest` was selected as the alternative ranker specifically because supervised training on `legacy_blocked` would merely reproduce the legacy rule, and supervised training on post-dated scarce reviews would introduce both selection bias and temporal leakage.
4. **Canonical ID & Timestamp Rules:** Missing or malformed IDs/timestamps/amounts/foreign keys are quarantined rather than guessed or silently dropped.

## Verification Evidence

Run `pytest -v` from `option-a/` using the repository virtualenv; the actual full run output (all `tests/test_api.py` and `tests/test_service.py` tests, including the post-dated `reviewed_outcomes` no-leakage regression) is saved in `evidence/pytest_output.txt`. `evidence/representative_outputs.json` and `evidence/sandbox_service_tests.txt` are earlier sandbox-era snapshots retained for provenance.

## Known Limitations

- Point-in-time features are computed on demand over SQLite tables (fast for hundreds to low tens of thousands of rows; production scale should materialize daily/hourly point-in-time feature snapshots or use a feature store).
- `IsolationForest` fits on the full active customer population as of `as_of`, so an individual customer's anomaly score can shift slightly as the surrounding cohort grows.
- Shared-device disambiguation uses account fan-out + behavioral signals; a more mature risk system would also incorporate IP/subnet proximity, merchant graph features, and analyst feedback loops with unbiased random-audit sampling.
