"""Automated service-layer tests for Option A: Fraud & Risk Intelligence."""
from __future__ import annotations

import pathlib
import sys
import tempfile

OPTION_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(OPTION_DIR) not in sys.path:
    sys.path.insert(0, str(OPTION_DIR))

from db import get_connection
from seed import seed_database
from service import (
    DEFAULT_AS_OF,
    NotFoundError,
    get_customer_detail,
    get_evaluation_report,
    get_quarantine_records,
    get_review_queue,
    ingest_raw_directory,
    normalize_identifier,
    parse_timestamp,
)


def make_seeded_conn():
    tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
    tmp.close()
    seed_database(db_path=tmp.name, reset=True)
    return get_connection(tmp.name), pathlib.Path(tmp.name)


def test_idempotent_ingestion_and_quarantine_reasons():
    conn, db_file = make_seeded_conn()
    try:
        raw_dir = OPTION_DIR / "data" / "raw"
        initial_cust = conn.execute("SELECT COUNT(*) FROM customers").fetchone()[0]
        initial_tx = conn.execute("SELECT COUNT(*) FROM transactions").fetchone()[0]
        initial_log = conn.execute("SELECT COUNT(*) FROM login_events").fetchone()[0]
        initial_q = conn.execute("SELECT COUNT(*) FROM quarantine_records").fetchone()[0]

        assert initial_cust == 240
        assert initial_q >= 10  # Invalid rows must be quarantined, not silently dropped

        # Re-run ingestion -> zero double counting in clean tables and quarantine table
        re_summary = ingest_raw_directory(conn, raw_dir, db_path=str(db_file))
        assert re_summary.customers_loaded == 0
        assert re_summary.transactions_loaded == 0
        assert re_summary.login_events_loaded == 0
        assert re_summary.duplicates_skipped > 0
        assert conn.execute("SELECT COUNT(*) FROM customers").fetchone()[0] == initial_cust
        assert conn.execute("SELECT COUNT(*) FROM transactions").fetchone()[0] == initial_tx
        assert conn.execute("SELECT COUNT(*) FROM login_events").fetchone()[0] == initial_log
        assert conn.execute("SELECT COUNT(*) FROM quarantine_records").fetchone()[0] == initial_q

        # Verify missing identifiers, invalid timestamps, negative amounts, and orphan references were quarantined
        q_info = get_quarantine_records(conn)
        reasons = set(q_info["by_reason"].keys())
        assert "missing_or_invalid_customer_id" in reasons
        assert "invalid_timestamp" in reasons
        assert "invalid_or_non_positive_amount" in reasons
        assert "unknown_customer_reference" in reasons
    finally:
        conn.close()
        db_file.unlink(missing_ok=True)


def test_messy_identifiers_and_mixed_timestamps_normalization():
    assert normalize_identifier(" cust_12 ", "CUST") == "CUST-0012"
    assert normalize_identifier("CUST-012", "CUST") == "CUST-0012"
    assert normalize_identifier("dev_fam_3", "DEV") == "DEV-FAM-03"
    assert normalize_identifier("   ", "CUST") is None

    assert parse_timestamp("2026-10-12T14:22:00Z") == "2026-10-12T14:22:00Z"
    assert parse_timestamp("12/10/2026 14:22:00") == "2026-10-12T14:22:00Z"
    assert parse_timestamp("2026/10/12 14:22:00") == "2026-10-12T14:22:00Z"
    assert parse_timestamp("not-a-timestamp") is None


def test_temporal_leakage_is_strictly_prevented():
    conn, db_file = make_seeded_conn()
    try:
        # CUST-0001 has a massive synthetic attack injected 2 days AFTER DEFAULT_AS_OF (2026-11-17)
        before_detail = get_customer_detail(conn, "CUST-0001", as_of=DEFAULT_AS_OF)
        after_detail = get_customer_detail(conn, "CUST-0001", as_of="2026-11-17T12:00:00Z")

        assert before_detail["risk"]["rule_score"] == 0.0
        assert before_detail["risk"]["features"]["failed_logins_24h"] == 0
        assert before_detail["risk"]["features"]["rapid_small_topups_24h"] == 0
        # All returned evidence events must be <= DEFAULT_AS_OF
        assert all(l["event_ts"] <= DEFAULT_AS_OF for l in before_detail["recent_logins_as_of"])
        assert all(t["event_ts"] <= DEFAULT_AS_OF for t in before_detail["recent_transactions_as_of"])

        # After the future event occurs, CUST-0001's score jumps significantly
        assert after_detail["risk"]["rule_score"] >= 60.0
        assert after_detail["risk"]["features"]["failed_logins_24h"] >= 4

        # Additional strict leakage check: insert a brand-new attack at as_of + 1 second -> score at as_of MUST NOT change
        conn.execute(
            "INSERT INTO login_events (login_id, customer_id, device_id, event_ts, success, ip_country) "
            "VALUES ('LOG-LEAK1', 'CUST-0001', 'DEV-0001', '2026-11-15T08:00:01Z', 0, 'SG')"
        )
        conn.commit()
        before_again = get_customer_detail(conn, "CUST-0001", as_of=DEFAULT_AS_OF)
        assert before_again["risk"]["rule_score"] == before_detail["risk"]["rule_score"]
        assert before_again["risk"]["features"] == before_detail["risk"]["features"]
    finally:
        conn.close()
        db_file.unlink(missing_ok=True)


def test_family_shared_devices_score_low_while_fraud_rings_and_ato_rank_top():
    conn, db_file = make_seeded_conn()
    try:
        q_rule = get_review_queue(conn, as_of=DEFAULT_AS_OF, limit=240, method="rule")
        by_cid = {item.customer_id: item for item in q_rule.queue}

        # Legitimate family-shared customers (CUST-0186..0203) should stay low-risk despite sharing devices
        family_scores = [by_cid[f"CUST-{i:04d}"].rule_score for i in range(186, 204)]
        assert max(family_scores) <= 15.0, f"Family shared devices scored too high: {max(family_scores)}"

        # Fraud ring (CUST-0204..0224) and ATO suspects (CUST-0225..0240) should dominate Top-20
        top20_ids = {item.customer_id for item in q_rule.queue[:20]}
        suspect_ids = {f"CUST-{i:04d}" for i in range(204, 241)}
        assert len(top20_ids.intersection(suspect_ids)) >= 18

        # Determinism check: calling twice yields identical scores & order
        q_rule_2 = get_review_queue(conn, as_of=DEFAULT_AS_OF, limit=20, method="rule")
        assert [(x.customer_id, x.rule_score, x.anomaly_score) for x in q_rule.queue[:20]] == [
            (x.customer_id, x.rule_score, x.anomaly_score) for x in q_rule_2.queue
        ]
    finally:
        conn.close()
        db_file.unlink(missing_ok=True)


def test_legacy_blocked_flag_does_not_leak_into_scores():
    conn, db_file = make_seeded_conn()
    try:
        before = get_customer_detail(conn, "CUST-0186", as_of=DEFAULT_AS_OF)["risk"]
        # Flip legacy_blocked flag for CUST-0186 -> score & anomaly score must remain identical
        conn.execute("UPDATE customers SET legacy_blocked = 1 - legacy_blocked WHERE customer_id = 'CUST-0186'")
        conn.commit()
        after = get_customer_detail(conn, "CUST-0186", as_of=DEFAULT_AS_OF)["risk"]
        assert before["rule_score"] == after["rule_score"]
        assert before["anomaly_score"] == after["anomaly_score"]
    finally:
        conn.close()
        db_file.unlink(missing_ok=True)


def test_post_dated_reviewed_outcomes_do_not_leak_into_features_scores_or_ranking():
    conn, db_file = make_seeded_conn()
    try:
        def snapshot():
            queue = get_review_queue(conn, as_of=DEFAULT_AS_OF, limit=240, method="rule")
            scored = [
                (
                    s.customer_id,
                    s.rule_score,
                    s.rule_rank,
                    s.anomaly_score,
                    s.anomaly_rank,
                    s.reason_codes,
                    s.features.model_dump(),
                )
                for s in queue.queue
            ]
            detail = get_customer_detail(conn, "CUST-0204", as_of=DEFAULT_AS_OF)["risk"]
            return (
                scored,
                queue.comparison.model_dump(),
                detail["rule_score"],
                detail["anomaly_score"],
                detail["features"],
            )

        before = snapshot()
        total_reviews = conn.execute("SELECT COUNT(*) FROM reviewed_outcomes").fetchone()[0]
        assert total_reviews > 0

        # Mutate every post-dated review and inject additional post-dated reviews on top suspects.
        conn.execute(
            "UPDATE reviewed_outcomes SET outcome = 'confirmed_legitimate', "
            "reviewed_at = '2026-12-31T23:59:59Z'"
        )
        for idx, scored in enumerate(before[0][:10]):
            conn.execute(
                "INSERT OR REPLACE INTO reviewed_outcomes "
                "(review_id, customer_id, outcome, reviewed_at, reviewer_note) "
                "VALUES (?, ?, 'confirmed_fraud', '2026-12-31T23:59:59Z', 'injected-test')",
                (f"REV-TEST-{idx}", scored[0]),
            )
        conn.commit()
        assert snapshot() == before

        # Removing all reviewed_outcomes rows also leaves features, scores, and ranks unchanged.
        conn.execute("DELETE FROM reviewed_outcomes")
        conn.commit()
        assert snapshot() == before
    finally:
        conn.close()
        db_file.unlink(missing_ok=True)


def test_alternative_isolation_forest_comparison_and_unknown_customer():
    conn, db_file = make_seeded_conn()
    try:
        q_anom = get_review_queue(conn, as_of=DEFAULT_AS_OF, limit=20, method="anomaly")
        assert q_anom.method_version == "iforest-v1.0"
        assert len(q_anom.queue) == 20
        assert q_anom.comparison.top_k_overlap_count >= 5
        assert q_anom.comparison.spearman_rank_correlation > 0.2

        eval_rep = get_evaluation_report(conn, as_of=DEFAULT_AS_OF)
        assert eval_rep["label_diagnostics"]["reviewed_outcomes_post_dated_after_as_of"] > 0

        # Unknown customer -> NotFoundError (404)
        try:
            get_customer_detail(conn, "CUST-9999", as_of=DEFAULT_AS_OF)
            raise AssertionError("Expected NotFoundError for unknown customer")
        except NotFoundError as exc:
            assert exc.status_code == 404
    finally:
        conn.close()
        db_file.unlink(missing_ok=True)
