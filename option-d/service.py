"""Core deterministic Data Governance & Privacy Intelligence engine for Option D.

Non-negotiable privacy & accuracy invariants (for Stage 3 live defense):
1. ZERO raw PII leakage: raw sensitive cell values are NEVER persisted to SQLite,
   NEVER returned in API responses or templates, and NEVER printed to application logs.
   A custom SafeRedactingFilter additionally scrubs accidental PII patterns on the module logger.
2. Evidence-backed confidence & false-positive suppression: a 16-digit order number is NOT
   an Indonesian NIK. Every 16-digit candidate is structurally validated against province code,
   regency/district bounds, and calendar DDMMYY birth date (including female +40 day rule),
   combined with column-name context.
3. Uninformative column names (`col_x`, `attr_7`, `field_9`) are detected from value structure,
   while ambiguous free-text columns (`notes`, `message`) that only occasionally contain emails
   or phones receive explicit moderate confidence + uncertainty notes.
4. Quasi-identifier combinations (e.g., date_of_birth + postal_code) are flagged at source level.
5. Honest governance framing: classifications are reviewable heuristic claims; the system
   NEVER asserts that any data source is "compliant".
"""
from __future__ import annotations

import csv
import datetime as dt
import json
import logging
import pathlib
import re
import sqlite3
from typing import Any, Optional

from models import DataSourceCreate, FindingReviewRequest, SensitivityLevel

GOVERNANCE_DISCLAIMER = (
    "Classifications and policy flags are heuristic discovery claims based on metadata and statistical "
    "pattern profiling to prioritize Data Protection Officer (DPO) review. They are NOT legal advice "
    "and do NOT constitute certification or proof of regulatory compliance."
)

SENSITIVITY_RANK: dict[str, int] = {
    "public": 0,
    "internal": 1,
    "confidential": 2,
    "restricted": 3,
}

# Official Indonesian BPS 2-digit province prefixes for structural NIK validation
VALID_ID_PROVINCE_CODES = {
    "11", "12", "13", "14", "15", "16", "17", "18", "19", "21",
    "31", "32", "33", "34", "35", "36",
    "51", "52", "53",
    "61", "62", "63", "64", "65",
    "71", "72", "73", "74", "75", "76",
    "81", "82",
    "91", "92", "93", "94", "95", "96",
}

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
PHONE_RE = re.compile(r"(?<!\d)(?:\+62|62|0)8[1-9][0-9\- ]{7,12}(?!\d)")
DIGITS_16_RE = re.compile(r"(?<!\d)(\d{16})(?!\d)")
ISO_DOB_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
POSTAL_5_RE = re.compile(r"^\d{5}$")
PERSON_NAME_RE = re.compile(r"^[A-Z][a-z]+(?:\s+[A-Z][a-z]+){1,3}$")

UNINFORMATIVE_COL_RE = re.compile(
    r"(?i)^(?:(?:col|field|attr|var)[_\-]?[a-z0-9]{1,2}|[cxfv][_\-]?[0-9]{1,2}|data|val)$"
)
ORDER_OR_REF_COL_HINTS = ("order", "invoice", "tx", "trx", "trans", "receipt", "tracking", "sku", "ticket")
NIK_COL_HINTS = ("nik", "ktp", "national_id", "gov_id", "identity_no", "id_number")
EMAIL_COL_HINTS = ("email", "e_mail", "mail")
PHONE_COL_HINTS = ("phone", "mobile", "hp", "telp", "whatsapp", "wa_number")
NAME_COL_HINTS = ("full_name", "customer_name", "employee_name", "person_name", "nama")
DOB_COL_HINTS = ("dob", "birth_date", "date_of_birth", "birthdate", "tgl_lahir")
POSTAL_COL_HINTS = ("postal", "zip", "kode_pos", "postcode")
FINANCIAL_COL_HINTS = ("salary", "gaji", "bank_account", "rekening", "iban", "payroll")


class SafeRedactingFilter(logging.Filter):
    """Defense-in-depth log filter ensuring emails, phones, and 16-digit IDs never leak to logs."""

    def filter(self, record: logging.LogRecord) -> bool:
        msg = record.getMessage()
        msg = EMAIL_RE.sub("[REDACTED_EMAIL]", msg)
        msg = PHONE_RE.sub("[REDACTED_PHONE]", msg)
        msg = DIGITS_16_RE.sub("[REDACTED_16DIGIT]", msg)
        record.msg = msg
        record.args = ()
        return True


logger = logging.getLogger("option_d.governance")
if not any(isinstance(f, SafeRedactingFilter) for f in logger.filters):
    logger.addFilter(SafeRedactingFilter())


class GovernanceError(Exception):
    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


class NotFoundError(GovernanceError):
    def __init__(self, message: str):
        super().__init__(message, status_code=404)


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def is_valid_nik_structure(candidate: str) -> bool:
    """Validate Indonesian 16-digit NIK structure (PPKKCC DDMMYY SSSS) to suppress order-ID false positives."""
    if not re.fullmatch(r"\d{16}", candidate):
        return False
    prov = candidate[0:2]
    regency = int(candidate[2:4])
    district = int(candidate[4:6])
    day_raw = int(candidate[6:8])
    month = int(candidate[8:10])
    year_2d = int(candidate[10:12])
    serial = int(candidate[12:16])

    if prov not in VALID_ID_PROVINCE_CODES:
        return False
    if regency < 1 or regency > 79 or district < 1:
        return False
    if serial == 0:
        return False

    # Female NIK encodes birth day as day + 40 (41..71)
    day = day_raw - 40 if day_raw > 40 else day_raw
    if day < 1 or day > 31 or month < 1 or month > 12:
        return False

    # Check calendar validity (use leap-year safe mapping 1900..2025)
    full_year = 2000 + year_2d if year_2d <= 25 else 1900 + year_2d
    try:
        dt.date(full_year, month, day)
    except ValueError:
        return False
    return True


def _is_uninformative_name(col_name: str) -> bool:
    return bool(UNINFORMATIVE_COL_RE.fullmatch(col_name.strip()))


def _infer_column_type(values: list[str]) -> str:
    if not values:
        return "empty"
    int_cnt = sum(1 for v in values if re.fullmatch(r"-?\d+", v))
    if int_cnt / len(values) >= 0.95:
        return "integer"
    float_cnt = sum(1 for v in values if re.fullmatch(r"-?\d+(?:\.\d+)?", v))
    if float_cnt / len(values) >= 0.95:
        return "numeric"
    date_cnt = sum(1 for v in values if ISO_DOB_RE.fullmatch(v) or re.fullmatch(r"\d{4}-\d{2}-\d{2}T.*", v))
    if date_cnt / len(values) >= 0.90:
        return "date_or_timestamp"
    avg_len = sum(len(v) for v in values) / len(values)
    if avg_len >= 35 or any(" " in v and len(v) >= 40 for v in values):
        return "free_text"
    return "string"


def _resolve_source_path(file_path: str) -> pathlib.Path:
    p = pathlib.Path(file_path)
    if p.is_absolute():
        return p
    return (pathlib.Path(__file__).resolve().parent / p).resolve()


def register_source(conn: sqlite3.Connection, payload: DataSourceCreate) -> dict[str, Any]:
    """Register or update a data source in the governance registry."""
    resolved = _resolve_source_path(payload.file_path)
    if not resolved.exists() or not resolved.is_file():
        raise NotFoundError(f"CSV file not found at configured path for source '{payload.source_code}'.")

    now = utc_now()
    existing = conn.execute(
        "SELECT id FROM data_sources WHERE source_code = ?",
        (payload.source_code,),
    ).fetchone()

    if existing:
        conn.execute(
            """
            UPDATE data_sources
            SET name = ?, source_type = ?, file_path = ?, access_scope = ?, owner = ?, description = ?
            WHERE id = ?
            """,
            (
                payload.name,
                payload.source_type,
                payload.file_path,
                payload.access_scope,
                payload.owner,
                payload.description,
                existing["id"],
            ),
        )
        source_id = existing["id"]
    else:
        cur = conn.execute(
            """
            INSERT INTO data_sources (source_code, name, source_type, file_path, access_scope, owner, description, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                payload.source_code,
                payload.name,
                payload.source_type,
                payload.file_path,
                payload.access_scope,
                payload.owner,
                payload.description,
                now,
            ),
        )
        source_id = int(cur.lastrowid)

    conn.commit()
    logger.info("Registered data source '%s' (access_scope=%s)", payload.source_code, payload.access_scope)
    return get_source_detail(conn, payload.source_code)["source"]


def _classify_column(
    col_name: str,
    values: list[str],
    inferred_type: str,
) -> tuple[list[dict[str, Any]], dict[str, Any], list[str], SensitivityLevel]:
    """Profile a column and classify PII/sensitivity using aggregate evidence ONLY (no raw samples stored)."""
    n = len(values)
    col_lower = col_name.lower()
    uninformative = _is_uninformative_name(col_name)

    email_hits = 0
    phone_hits = 0
    digits16_hits = 0
    valid_nik_hits = 0
    dob_hits = 0
    postal_hits = 0
    name_hits = 0

    for v in values:
        if EMAIL_RE.search(v):
            email_hits += 1
        if PHONE_RE.search(v):
            phone_hits += 1
        d16_matches = DIGITS_16_RE.findall(v)
        if d16_matches:
            digits16_hits += 1
            if any(is_valid_nik_structure(cand) for cand in d16_matches):
                valid_nik_hits += 1
        if ISO_DOB_RE.fullmatch(v):
            try:
                yr = int(v[:4])
                if 1930 <= yr <= 2015:
                    dob_hits += 1
            except ValueError:
                pass
        if POSTAL_5_RE.fullmatch(v):
            postal_hits += 1
        if PERSON_NAME_RE.fullmatch(v):
            name_hits += 1

    def ratio(c: int) -> float:
        return round(c / n, 4) if n else 0.0

    pattern_stats = {
        "email_match_ratio": ratio(email_hits),
        "phone_match_ratio": ratio(phone_hits),
        "digits_16_match_ratio": ratio(digits16_hits),
        "valid_nik_structure_ratio": ratio(valid_nik_hits),
        "dob_date_ratio": ratio(dob_hits),
        "postal_5_ratio": ratio(postal_hits),
        "person_name_ratio": ratio(name_hits),
        "uninformative_column_name": uninformative,
    }

    findings: list[dict[str, Any]] = []
    fp_notes: list[str] = []

    # 1. National ID (Indonesian NIK) vs 16-digit false-positive suppression
    if digits16_hits > 0:
        nik_ratio = ratio(valid_nik_hits)
        d16_ratio = ratio(digits16_hits)
        has_order_hint = any(h in col_lower for h in ORDER_OR_REF_COL_HINTS)
        has_nik_hint = any(h in col_lower for h in NIK_COL_HINTS)

        if valid_nik_hits == 0:
            fp_notes.append(
                f"Suppressed false positive: {digits16_hits}/{n} rows matched 16-digit numbers, "
                f"but 0/{digits16_hits} passed Indonesian NIK structure checks (province/regency/DDMMYY date)."
                + (" Column name also indicates order/reference identifier." if has_order_hint else "")
            )
        elif has_order_hint and nik_ratio < 0.7:
            fp_notes.append(
                f"Suppressed likely false positive on order/reference column: only {valid_nik_hits}/{digits16_hits} "
                "16-digit values passed NIK structure validation."
            )
        else:
            # Valid NIK structure found!
            if nik_ratio >= 0.7:
                conf = 0.96 if has_nik_hint else (0.88 if uninformative else 0.85)
                unc = (
                    "Detected from value structure despite uninformative column name; confirm with data owner."
                    if uninformative
                    else None
                )
            else:
                conf = 0.62
                unc = (
                    f"Only {valid_nik_hits}/{n} rows ({nik_ratio*100:.1f}%) matched valid NIK structure in mixed/free-text column; manual verification required."
                )
            findings.append(
                {
                    "pii_category": "national_id_nik",
                    "sensitivity_level": "restricted",
                    "confidence": round(conf, 2),
                    "uncertainty_note": unc,
                    "evidence_summary": (
                        f"{valid_nik_hits}/{n} non-null rows ({nik_ratio*100:.1f}%) matched 16-digit Indonesian NIK "
                        f"structure (valid province + calendar birth-date encoding); column_name_signal={has_nik_hint}, "
                        f"uninformative_name={uninformative}. Raw values omitted."
                    ),
                    "matched_row_count": valid_nik_hits,
                    "match_ratio": nik_ratio,
                }
            )

    # 2. Email addresses (structured column vs embedded in ambiguous free-text)
    if email_hits > 0:
        er = ratio(email_hits)
        has_email_hint = any(h in col_lower for h in EMAIL_COL_HINTS)
        if er >= 0.7:
            conf = 0.97 if has_email_hint else (0.89 if uninformative else 0.90)
            unc = "Uninformative column name; classification relies on value pattern." if uninformative else None
            cat = "email_address"
        else:
            conf = round(min(0.75, 0.45 + er), 2)
            unc = (
                f"Ambiguous/mixed free-text column: email pattern detected in {email_hits}/{n} rows ({er*100:.1f}%). "
                "Human review needed to confirm scope and remediation."
            )
            cat = "embedded_email_in_freetext"
        findings.append(
            {
                "pii_category": cat,
                "sensitivity_level": "confidential",
                "confidence": conf,
                "uncertainty_note": unc,
                "evidence_summary": (
                    f"{email_hits}/{n} non-null rows ({er*100:.1f}%) matched RFC-like email pattern; "
                    f"inferred_type={inferred_type}, column_name_signal={has_email_hint}. Raw values omitted."
                ),
                "matched_row_count": email_hits,
                "match_ratio": er,
            }
        )

    # 3. Indonesian mobile phone numbers (structured vs embedded)
    if phone_hits > 0 and digits16_hits == 0:
        pr = ratio(phone_hits)
        has_phone_hint = any(h in col_lower for h in PHONE_COL_HINTS)
        if pr >= 0.7:
            conf = 0.95 if has_phone_hint else (0.86 if uninformative else 0.88)
            unc = "Uninformative column name; classification relies on Indonesian mobile prefix pattern." if uninformative else None
            cat = "phone_number"
        else:
            conf = round(min(0.74, 0.44 + pr), 2)
            unc = (
                f"Ambiguous/mixed free-text column: phone pattern detected in {phone_hits}/{n} rows ({pr*100:.1f}%). "
                "Verify whether genuine customer phone numbers are leaking into text."
            )
            cat = "embedded_phone_in_freetext"
        findings.append(
            {
                "pii_category": cat,
                "sensitivity_level": "confidential",
                "confidence": conf,
                "uncertainty_note": unc,
                "evidence_summary": (
                    f"{phone_hits}/{n} non-null rows ({pr*100:.1f}%) matched Indonesian mobile phone format (+62/08...); "
                    f"inferred_type={inferred_type}, column_name_signal={has_phone_hint}. Raw values omitted."
                ),
                "matched_row_count": phone_hits,
                "match_ratio": pr,
            }
        )

    # 4. Person full names (requires column hint + capitalized multi-token pattern to avoid city/product false positives)
    if any(h in col_lower for h in NAME_COL_HINTS) and name_hits > 0:
        nr = ratio(name_hits)
        if nr >= 0.5:
            findings.append(
                {
                    "pii_category": "person_name",
                    "sensitivity_level": "confidential",
                    "confidence": 0.90,
                    "uncertainty_note": None,
                    "evidence_summary": (
                        f"{name_hits}/{n} non-null rows ({nr*100:.1f}%) matched multi-token person name format "
                        "combined with explicit name column metadata. Raw values omitted."
                    ),
                    "matched_row_count": name_hits,
                    "match_ratio": nr,
                }
            )

    # 5. Financial / HR sensitive columns (salary, bank account)
    if any(h in col_lower for h in FINANCIAL_COL_HINTS) and n > 0:
        is_bank = any(k in col_lower for k in ("bank", "rekening", "iban"))
        findings.append(
            {
                "pii_category": "bank_account_number" if is_bank else "compensation_salary",
                "sensitivity_level": "restricted",
                "confidence": 0.91,
                "uncertainty_note": "Classification combines column metadata with numeric profile; verify scope with HR/Finance owner.",
                "evidence_summary": (
                    f"Column metadata matched sensitive financial/HR pattern across {n} non-null rows "
                    f"(inferred_type={inferred_type}). Raw values omitted."
                ),
                "matched_row_count": n,
                "match_ratio": 1.0,
            }
        )

    # 6. Quasi-identifiers (date of birth, postal code)
    if any(h in col_lower for h in DOB_COL_HINTS) and ratio(dob_hits) >= 0.7:
        dr = ratio(dob_hits)
        findings.append(
            {
                "pii_category": "quasi_id_date_of_birth",
                "sensitivity_level": "internal",
                "confidence": 0.88,
                "uncertainty_note": "Quasi-identifier: identifying when combined with postal code, city, or department.",
                "evidence_summary": (
                    f"{dob_hits}/{n} non-null rows ({dr*100:.1f}%) matched birth-date range (1930-2015) "
                    "with birth-date column metadata. Raw values omitted."
                ),
                "matched_row_count": dob_hits,
                "match_ratio": dr,
            }
        )
    elif any(h in col_lower for h in POSTAL_COL_HINTS) and ratio(postal_hits) >= 0.7:
        zr = ratio(postal_hits)
        findings.append(
            {
                "pii_category": "quasi_id_postal_code",
                "sensitivity_level": "internal",
                "confidence": 0.84,
                "uncertainty_note": "Quasi-identifier: identifying when combined with birth date or demographic attributes.",
                "evidence_summary": (
                    f"{postal_hits}/{n} non-null rows ({zr*100:.1f}%) matched 5-digit postal code format "
                    "with postal-code column metadata. Raw values omitted."
                ),
                "matched_row_count": postal_hits,
                "match_ratio": zr,
            }
        )

    # Determine column-level sensitivity
    col_sens: SensitivityLevel = "public"
    for f in findings:
        lvl = f["sensitivity_level"]
        if SENSITIVITY_RANK[lvl] > SENSITIVITY_RANK[col_sens]:
            col_sens = lvl
    if col_sens == "public" and any(k in col_lower for k in ("order", "amount", "department", "service", "level")):
        col_sens = "internal"

    return findings, pattern_stats, fp_notes, col_sens


def scan_source(conn: sqlite3.Connection, source_code: str) -> dict[str, Any]:
    """Profile CSV columns, classify PII & sensitivity, evaluate policies, and persist WITHOUT raw values."""
    src = conn.execute("SELECT * FROM data_sources WHERE source_code = ?", (source_code,)).fetchone()
    if not src:
        raise NotFoundError(f"Data source '{source_code}' not found.")

    resolved = _resolve_source_path(src["file_path"])
    if not resolved.exists():
        raise NotFoundError(f"CSV file missing for source '{source_code}'.")

    with resolved.open("r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        columns = list(reader.fieldnames or [])
        rows = list(reader)

    if not columns:
        raise GovernanceError(f"CSV file for source '{source_code}' has no header columns.", status_code=422)

    now = utc_now()
    row_count = len(rows)
    source_id = src["id"]

    # Refresh column profiles for this source
    conn.execute("DELETE FROM column_profiles WHERE source_id = ?", (source_id,))

    all_new_findings: list[dict[str, Any]] = []
    highest_sens: SensitivityLevel = "public"
    quasi_cols_found: list[str] = []

    for col in columns:
        raw_vals = [(r.get(col) or "").strip() for r in rows]
        non_null_vals = [v for v in raw_vals if v != ""]
        non_null_cnt = len(non_null_vals)
        null_ratio = round((row_count - non_null_cnt) / row_count, 4) if row_count else 0.0
        distinct_cnt = len(set(non_null_vals))
        min_len = min((len(v) for v in non_null_vals), default=0)
        max_len = max((len(v) for v in non_null_vals), default=0)
        inferred_type = _infer_column_type(non_null_vals)

        col_findings, pattern_stats, fp_notes, col_sens = _classify_column(col, non_null_vals, inferred_type)
        if SENSITIVITY_RANK[col_sens] > SENSITIVITY_RANK[highest_sens]:
            highest_sens = col_sens

        for f_item in col_findings:
            f_item["column_name"] = col
            all_new_findings.append(f_item)
            if f_item["pii_category"].startswith("quasi_id_"):
                quasi_cols_found.append(col)

        conn.execute(
            """
            INSERT INTO column_profiles (
                source_id, column_name, inferred_type, row_count, non_null_count, null_ratio,
                distinct_count, min_len, max_len, pattern_stats_json, sensitivity_level,
                false_positive_notes_json, scanned_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                source_id,
                col,
                inferred_type,
                row_count,
                non_null_cnt,
                null_ratio,
                distinct_cnt,
                min_len,
                max_len,
                json.dumps(pattern_stats, sort_keys=True),
                col_sens,
                json.dumps(fp_notes),
                now,
            ),
        )

    # Detect quasi-identifier combination risk (e.g., date_of_birth + postal_code in same table)
    if len(set(quasi_cols_found)) >= 2:
        combo_cols = ", ".join(sorted(set(quasi_cols_found)))
        all_new_findings.append(
            {
                "column_name": f"[COMBINATION: {combo_cols}]",
                "pii_category": "quasi_identifier_combination",
                "sensitivity_level": "confidential",
                "confidence": 0.82,
                "uncertainty_note": "Individual columns are indirect, but together increase re-identification risk.",
                "evidence_summary": (
                    f"Multiple quasi-identifier columns ({combo_cols}) co-occur in the same dataset "
                    f"({row_count} rows). Raw values omitted."
                ),
                "matched_row_count": row_count,
                "match_ratio": 1.0,
            }
        )
        if SENSITIVITY_RANK["confidential"] > SENSITIVITY_RANK[highest_sens]:
            highest_sens = "confidential"

    # Upsert findings while preserving any existing human review status on re-scan!
    for f_item in all_new_findings:
        existing_f = conn.execute(
            "SELECT id FROM findings WHERE source_id = ? AND column_name = ? AND pii_category = ?",
            (source_id, f_item["column_name"], f_item["pii_category"]),
        ).fetchone()
        if existing_f:
            conn.execute(
                """
                UPDATE findings
                SET sensitivity_level = ?, confidence = ?, uncertainty_note = ?, evidence_summary = ?,
                    matched_row_count = ?, match_ratio = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    f_item["sensitivity_level"],
                    f_item["confidence"],
                    f_item["uncertainty_note"],
                    f_item["evidence_summary"],
                    f_item["matched_row_count"],
                    f_item["match_ratio"],
                    now,
                    existing_f["id"],
                ),
            )
        else:
            conn.execute(
                """
                INSERT INTO findings (
                    source_id, column_name, pii_category, sensitivity_level, confidence,
                    uncertainty_note, evidence_summary, matched_row_count, match_ratio,
                    status, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?)
                """,
                (
                    source_id,
                    f_item["column_name"],
                    f_item["pii_category"],
                    f_item["sensitivity_level"],
                    f_item["confidence"],
                    f_item["uncertainty_note"],
                    f_item["evidence_summary"],
                    f_item["matched_row_count"],
                    f_item["match_ratio"],
                    now,
                    now,
                ),
            )

    conn.execute(
        """
        UPDATE data_sources
        SET row_count = ?, column_count = ?, highest_sensitivity = ?, last_scanned_at = ?
        WHERE id = ?
        """,
        (row_count, len(columns), highest_sens, now, source_id),
    )

    # Evaluate simple governance policies for this source
    _evaluate_source_policies(conn, source_id, now)
    conn.commit()

    logger.info(
        "Scanned source '%s': rows=%d cols=%d findings=%d highest_sensitivity=%s",
        source_code,
        row_count,
        len(columns),
        len(all_new_findings),
        highest_sens,
    )
    return get_source_detail(conn, source_code)


def _evaluate_source_policies(conn: sqlite3.Connection, source_id: int, evaluated_at: str) -> None:
    """Evaluate simple governance policies using active (non-false-positive) findings + registry metadata."""
    src = conn.execute("SELECT * FROM data_sources WHERE id = ?", (source_id,)).fetchone()
    active_findings = conn.execute(
        "SELECT column_name, pii_category, sensitivity_level FROM findings "
        "WHERE source_id = ? AND status != 'false_positive'",
        (source_id,),
    ).fetchall()

    conn.execute("DELETE FROM policy_violations WHERE source_id = ?", (source_id,))
    violations: list[tuple[str, str, str, list[str]]] = []

    restricted_cols = sorted({f["column_name"] for f in active_findings if f["sensitivity_level"] == "restricted"})
    conf_cols = sorted({f["column_name"] for f in active_findings if f["sensitivity_level"] == "confidential"})
    all_pii_cols = sorted({f["column_name"] for f in active_findings if f["sensitivity_level"] in ("confidential", "restricted")})

    # Policy 1: Restricted data in broadly accessible source (all_staff or engineering)
    if restricted_cols and src["access_scope"] in ("all_staff", "engineering"):
        violations.append(
            (
                "POL-ACCESS-RESTRICTED",
                "high",
                f"Restricted PII detected in source accessible to '{src['access_scope']}'. Restrict access or tokenize columns.",
                restricted_cols,
            )
        )

    # Policy 2: Confidential PII in all_staff source
    if conf_cols and src["access_scope"] == "all_staff":
        violations.append(
            (
                "POL-ACCESS-CONFIDENTIAL",
                "medium",
                "Confidential personal data present in a source accessible to 'all_staff'. Enforce least-privilege access.",
                conf_cols,
            )
        )

    # Policy 3: PII detected inside application logs
    if src["source_type"] == "logs" and all_pii_cols:
        violations.append(
            (
                "POL-LOG-PII-EXPOSURE",
                "high",
                "Personal data patterns detected in application logs. Implement log scrubbing at ingestion/emission.",
                all_pii_cols,
            )
        )

    # Policy 4: Missing data owner on a source with sensitive data (or any registered source)
    if not src["owner"]:
        sev = "high" if all_pii_cols else "medium"
        violations.append(
            (
                "POL-META-MISSING-OWNER",
                sev,
                "Data source has no assigned owner in the registry; accountability for remediation is unclear.",
                all_pii_cols,
            )
        )

    # Policy 5: Missing source description
    if not src["description"]:
        violations.append(
            (
                "POL-META-MISSING-DESCRIPTION",
                "low",
                "Data source is missing a business description in the metadata registry.",
                [],
            )
        )

    for pol_id, severity, summary, cols in violations:
        conn.execute(
            """
            INSERT INTO policy_violations (source_id, policy_id, severity, summary, affected_columns_json, evaluated_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (source_id, pol_id, severity, summary, json.dumps(cols), evaluated_at),
        )


def review_finding(conn: sqlite3.Connection, finding_id: int, req: FindingReviewRequest) -> dict[str, Any]:
    """Record a human review/remediation decision with an immutable audit trail and re-evaluate policies."""
    row = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
    if not row:
        raise NotFoundError(f"Finding #{finding_id} not found.")

    action_to_status = {
        "confirm": "confirmed",
        "false_positive": "false_positive",
        "assign": "assigned",
        "remediate": "remediated",
    }
    new_status = action_to_status[req.action]

    if req.action == "assign" and not (req.assigned_to and req.assigned_to.strip()):
        raise GovernanceError("assigned_to is required when action is 'assign'.", status_code=422)

    prev_status = row["status"]
    assigned_to = req.assigned_to.strip() if req.assigned_to and req.assigned_to.strip() else row["assigned_to"]
    remediation_action = (
        req.remediation_action.strip()
        if req.remediation_action and req.remediation_action.strip()
        else row["remediation_action"]
    )
    now = utc_now()

    conn.execute(
        """
        UPDATE findings
        SET status = ?, assigned_to = ?, remediation_action = ?, updated_at = ?
        WHERE id = ?
        """,
        (new_status, assigned_to, remediation_action, now, finding_id),
    )
    conn.execute(
        """
        INSERT INTO review_audit_logs (
            finding_id, reviewer_id, action, previous_status, new_status,
            assigned_to, remediation_action, note, created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            finding_id,
            req.reviewer_id,
            req.action,
            prev_status,
            new_status,
            assigned_to,
            remediation_action,
            req.note.strip(),
            now,
        ),
    )

    # Re-evaluate policies (e.g., marking a finding as false_positive may clear a violation).
    _evaluate_source_policies(conn, row["source_id"], now)
    conn.commit()
    logger.info(
        "Finding #%d reviewed by '%s': %s (%s -> %s)",
        finding_id,
        req.reviewer_id,
        req.action,
        prev_status,
        new_status,
    )
    return get_finding_detail(conn, finding_id)


def list_sources(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    rows = conn.execute(
        """
        SELECT ds.*,
               (SELECT COUNT(*) FROM findings f WHERE f.source_id = ds.id) AS finding_count,
               (SELECT COUNT(*) FROM policy_violations pv WHERE pv.source_id = ds.id) AS violation_count
        FROM data_sources ds
        ORDER BY ds.source_code ASC
        """
    ).fetchall()
    return [dict(r) for r in rows]


def get_source_detail(conn: sqlite3.Connection, source_code: str) -> dict[str, Any]:
    src = conn.execute("SELECT * FROM data_sources WHERE source_code = ?", (source_code,)).fetchone()
    if not src:
        raise NotFoundError(f"Data source '{source_code}' not found.")

    profiles = [
        {
            "column_name": r["column_name"],
            "inferred_type": r["inferred_type"],
            "row_count": r["row_count"],
            "non_null_count": r["non_null_count"],
            "null_ratio": r["null_ratio"],
            "distinct_count": r["distinct_count"],
            "min_len": r["min_len"],
            "max_len": r["max_len"],
            "pattern_stats": json.loads(r["pattern_stats_json"]),
            "sensitivity_level": r["sensitivity_level"],
            "false_positive_notes": json.loads(r["false_positive_notes_json"]),
            "scanned_at": r["scanned_at"],
        }
        for r in conn.execute(
            "SELECT * FROM column_profiles WHERE source_id = ? ORDER BY id ASC",
            (src["id"],),
        ).fetchall()
    ]

    findings = [
        dict(r)
        for r in conn.execute(
            "SELECT * FROM findings WHERE source_id = ? ORDER BY confidence DESC, id ASC",
            (src["id"],),
        ).fetchall()
    ]

    violations = [
        {
            "id": r["id"],
            "policy_id": r["policy_id"],
            "severity": r["severity"],
            "summary": r["summary"],
            "affected_columns": json.loads(r["affected_columns_json"]),
            "evaluated_at": r["evaluated_at"],
        }
        for r in conn.execute(
            "SELECT * FROM policy_violations WHERE source_id = ? ORDER BY id ASC",
            (src["id"],),
        ).fetchall()
    ]

    return {
        "source": dict(src),
        "column_profiles": profiles,
        "findings": findings,
        "policy_violations": violations,
        "disclaimer": GOVERNANCE_DISCLAIMER,
    }


def list_findings(
    conn: sqlite3.Connection,
    status: Optional[str] = None,
    sensitivity: Optional[str] = None,
    source_code: Optional[str] = None,
) -> list[dict[str, Any]]:
    clauses: list[str] = []
    params: list[Any] = []
    if status:
        clauses.append("f.status = ?")
        params.append(status)
    if sensitivity:
        clauses.append("f.sensitivity_level = ?")
        params.append(sensitivity)
    if source_code:
        clauses.append("ds.source_code = ?")
        params.append(source_code)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    rows = conn.execute(
        f"""
        SELECT f.*, ds.source_code, ds.name AS source_name, ds.access_scope, ds.owner AS source_owner
        FROM findings f
        JOIN data_sources ds ON ds.id = f.source_id
        {where_sql}
        ORDER BY
            CASE f.sensitivity_level
                WHEN 'restricted' THEN 3
                WHEN 'confidential' THEN 2
                WHEN 'internal' THEN 1
                ELSE 0
            END DESC,
            f.confidence DESC,
            f.id ASC
        """,
        params,
    ).fetchall()
    return [dict(r) for r in rows]


def get_finding_detail(conn: sqlite3.Connection, finding_id: int) -> dict[str, Any]:
    row = conn.execute(
        """
        SELECT f.*, ds.source_code, ds.name AS source_name, ds.access_scope, ds.owner AS source_owner
        FROM findings f
        JOIN data_sources ds ON ds.id = f.source_id
        WHERE f.id = ?
        """,
        (finding_id,),
    ).fetchone()
    if not row:
        raise NotFoundError(f"Finding #{finding_id} not found.")

    audit_rows = conn.execute(
        "SELECT * FROM review_audit_logs WHERE finding_id = ? ORDER BY id ASC",
        (finding_id,),
    ).fetchall()

    return {
        "finding": dict(row),
        "audit_logs": [dict(a) for a in audit_rows],
        "disclaimer": GOVERNANCE_DISCLAIMER,
    }


def list_all_violations(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    rows = conn.execute(
        """
        SELECT pv.id, ds.source_code, ds.name AS source_name, ds.access_scope, ds.owner,
               pv.policy_id, pv.severity, pv.summary, pv.affected_columns_json, pv.evaluated_at
        FROM policy_violations pv
        JOIN data_sources ds ON ds.id = pv.source_id
        ORDER BY
            CASE pv.severity WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END DESC,
            ds.source_code ASC
        """
    ).fetchall()
    return [
        {
            "id": r["id"],
            "source_code": r["source_code"],
            "source_name": r["source_name"],
            "access_scope": r["access_scope"],
            "owner": r["owner"],
            "policy_id": r["policy_id"],
            "severity": r["severity"],
            "summary": r["summary"],
            "affected_columns": json.loads(r["affected_columns_json"]),
            "evaluated_at": r["evaluated_at"],
        }
        for r in rows
    ]


def list_audit_logs(conn: sqlite3.Connection, limit: int = 50) -> list[dict[str, Any]]:
    rows = conn.execute(
        """
        SELECT a.*, f.column_name, f.pii_category, ds.source_code
        FROM review_audit_logs a
        JOIN findings f ON f.id = a.finding_id
        JOIN data_sources ds ON ds.id = f.source_id
        ORDER BY a.id DESC
        LIMIT ?
        """,
        (limit,),
    ).fetchall()
    return [dict(r) for r in rows]
