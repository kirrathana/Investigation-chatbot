"""High-speed Polars CSV/Excel parsers, Learn-Once column-mapping fingerprints,
rejected-row logging, and IO-initiated local PDF OCR with low-confidence review.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import polars as pl
from sqlalchemy import insert
from sqlalchemy.orm import Session

from ..models import (
    BankTransaction,
    CAFRecord,
    CDRRecord,
    EvidenceFile,
    IPDRRecord,
    LayoutFingerprint,
)
from .scanner import compute_sha256

# Canonical schema aliases for automatic vendor normalization (Airtel, Jio, Vi, HDFC, IOB, SBI, etc.)
HEADER_SYNONYMS: dict[str, dict[str, list[str]]] = {
    "CDR": {
        "calling_number": ["calling_number", "a_party", "a_number", "caller", "calling_no", "msisdn_a", "source_number", "calling_party"],
        "called_number": ["called_number", "b_party", "b_number", "callee", "called_no", "msisdn_b", "dest_number", "called_party", "dialed_no"],
        "call_type": ["call_type", "service_type", "type", "call_direction", "event_type"],
        "call_datetime": ["call_datetime", "call_date_time", "timestamp", "datetime", "start_time", "call_time", "date_time"],
        "call_date": ["call_date", "date"],
        "call_time": ["call_time_only", "time"],
        "duration_sec": ["duration_sec", "duration", "call_duration", "dur_sec", "dur", "duration_s"],
        "imei": ["imei", "imei_no", "device_imei", "handset_imei"],
        "imsi": ["imsi", "imsi_no", "sim_imsi"],
        "cell_id": ["cell_id", "first_cgi", "cgi", "cellid", "tower_id", "bts_id", "first_cell_id"],
        "tower_location": ["tower_location", "cell_location", "location", "bts_address", "site_address", "tower_addr"],
        "roaming_circle": ["roaming_circle", "circle", "roaming", "lsa"],
    },
    "IPDR": {
        "subscriber_number": ["subscriber_number", "msisdn", "phone", "mobile_no", "calling_number", "user_id"],
        "private_ip": ["private_ip", "source_ip", "src_ip", "lan_ip", "internal_ip", "translated_from_ip"],
        "public_ip": ["public_ip", "nat_ip", "translated_ip", "external_ip", "pub_ip"],
        "port": ["port", "source_port", "src_port", "nat_port", "public_port"],
        "dest_ip": ["dest_ip", "destination_ip", "dst_ip", "remote_ip", "target_ip"],
        "dest_port": ["dest_port", "destination_port", "dst_port", "remote_port"],
        "protocol": ["protocol", "proto", "ip_proto"],
        "start_time": ["start_time", "session_start", "timestamp", "datetime", "start_datetime"],
        "end_time": ["end_time", "session_end", "stop_time", "end_datetime"],
        "bytes_up": ["bytes_up", "uplink_bytes", "tx_bytes", "upload_bytes"],
        "bytes_down": ["bytes_down", "downlink_bytes", "rx_bytes", "download_bytes"],
        "cell_id": ["cell_id", "cgi", "tower_id", "bts_id"],
    },
    "BANK": {
        "account_number": ["account_number", "acct_no", "account_no", "a/c_no", "acc_no", "account", "ac_no"],
        "account_holder": ["account_holder", "holder_name", "customer_name", "acct_name"],
        "bank_name": ["bank_name", "bank", "institution"],
        "ifsc": ["ifsc", "ifsc_code", "branch_ifsc"],
        "txn_datetime": [
            "txn_datetime", "transaction_datetime", "transaction_date", "tran_date",
            "txn_date", "value_date", "value_dt", "date_time", "timestamp", "date",
        ],
        "txn_type": ["txn_type", "type", "dr_cr", "cr_dr", "direction", "debit_credit"],
        "amount": ["amount", "txn_amount", "amt", "amount_inr"],
        "debit_amount": [
            "debit", "debit_amount", "withdrawal", "withdrawal_amt", "withdrawal_amount_inr",
            "withdrawal_amount", "dr_amount", "dr",
        ],
        "credit_amount": [
            "credit", "credit_amount", "deposit", "deposit_amt", "deposit_amount_inr",
            "deposit_amount", "cr_amount", "cr",
        ],
        "balance_after": [
            "balance_after", "balance", "balance_inr", "closing_balance", "running_balance", "bal",
        ],
        "counterparty_account": ["counterparty_account", "beneficiary_account", "to_from_account", "other_account", "cp_account", "party_acct"],
        "counterparty_name": ["counterparty_name", "beneficiary_name", "party_name", "cp_name", "remitter_name"],
        "utr_ref": [
            "utr_ref", "utr", "reference_number", "reference_no", "ref_no_cheque_no",
            "chq_ref_no", "ref_no", "rrn", "txn_ref", "cheque_ref", "cheque_number", "chqno",
        ],
        "channel": ["channel", "mode", "payment_mode", "txn_mode"],
        "narration": ["narration", "description", "remarks", "transaction_remarks", "particulars", "memo"],
    },
    "CAF": {
        "phone_number": ["phone_number", "msisdn", "mobile_no", "mobile", "phone"],
        "subscriber_name": ["subscriber_name", "name", "customer_name", "full_name"],
        "father_or_spouse": ["father_or_spouse", "father_name", "spouse_name", "s_o", "guardian"],
        "dob": ["dob", "date_of_birth", "birth_date"],
        "address": ["address", "permanent_address", "correspondence_address", "addr"],
        "id_type": ["id_type", "poi_type", "doc_type"],
        "id_number": ["id_number", "poi_number", "aadhaar", "doc_number", "id_no"],
        "activation_date": ["activation_date", "act_date", "doa"],
        "circle": ["circle", "lsa", "region"],
        "operator": ["operator", "tsp", "provider", "carrier"],
        "imei": ["imei", "device_imei"],
    },
}

DATETIME_FORMATS = [
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%dT%H:%M:%S",
    "%Y-%m-%d %H:%M",
    "%d-%m-%Y %H:%M:%S",
    "%d/%m/%Y %H:%M:%S",
    "%d-%m-%Y %H:%M",
    "%d/%m/%Y %H:%M",
    "%Y/%m/%d %H:%M:%S",
    "%Y-%m-%d",
    "%d-%m-%Y",
    "%d/%m/%Y",
]


def _normalize_col(col: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", col.strip().lower()).strip("_")


def compute_header_signature(headers: list[str], file_type: str) -> str:
    norm = sorted(_normalize_col(h) for h in headers if h)
    payload = f"{file_type}|{'|'.join(norm)}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:24]


def _infer_provider(filename: str, headers: list[str]) -> str:
    combined = (filename + " " + " ".join(headers)).lower()
    for p in ("airtel", "jio", "vi", "vodafone", "bsnl", "hdfc", "iob", "sbi", "axis", "icici", "indian bank"):
        if p in combined:
            return p.upper()
    return "GENERIC"


def _resolve_or_learn_mapping(
    db: Session,
    headers: list[str],
    file_type: str,
    filename: str,
    custom_mapping: dict[str, str] | None = None,
) -> tuple[dict[str, str], str, bool]:
    """Learn-Once column-mapping fingerprint loader.
    Returns (canonical->source_col mapping, header_signature, was_fingerprint_reused).
    """
    sig = compute_header_signature(headers, file_type)
    existing = db.query(LayoutFingerprint).filter(LayoutFingerprint.header_signature == sig).first()

    if existing and not custom_mapping:
        existing.hit_count += 1
        existing.updated_at = datetime.now(timezone.utc)
        db.commit()
        return json.loads(existing.column_mapping_json), sig, True

    mapping: dict[str, str] = {}
    if custom_mapping:
        mapping = dict(custom_mapping)
    else:
        norm_to_orig = {_normalize_col(h): h for h in headers}
        synonyms = HEADER_SYNONYMS.get(file_type, {})
        for canonical, candidates in synonyms.items():
            for cand in candidates:
                nc = _normalize_col(cand)
                if nc in norm_to_orig:
                    mapping[canonical] = norm_to_orig[nc]
                    break

    if existing:
        existing.column_mapping_json = json.dumps(mapping)
        existing.hit_count += 1
        existing.updated_at = datetime.now(timezone.utc)
        db.commit()
        return mapping, sig, True

    fp = LayoutFingerprint(
        header_signature=sig,
        file_type=file_type,
        provider_hint=_infer_provider(filename, headers),
        raw_headers_json=json.dumps(headers),
        column_mapping_json=json.dumps(mapping),
        hit_count=1,
    )
    db.add(fp)
    db.commit()
    return mapping, sig, False


def _clean_str(val: Any) -> str:
    if val is None:
        return ""
    s = str(val).strip()
    if s.lower() in {"nan", "none", "null"}:
        return ""
    return s


def _clean_phone(val: Any) -> str:
    s = _clean_str(val)
    digits = re.sub(r"\D", "", s)
    if len(digits) == 12 and digits.startswith("91"):
        return digits[2:]
    if len(digits) == 11 and digits.startswith("0"):
        return digits[1:]
    return digits if digits else s


def _parse_dt(val: Any) -> datetime | None:
    if isinstance(val, datetime):
        return val.replace(tzinfo=None)
    s = _clean_str(val)
    if not s:
        return None
    for fmt in DATETIME_FORMATS:
        try:
            return datetime.strptime(s, fmt)
        except ValueError:
            continue
    try:
        return datetime.fromisoformat(s.replace("Z", "")).replace(tzinfo=None)
    except Exception:
        return None


def _parse_float(val: Any) -> float | None:
    s = _clean_str(val).replace(",", "").replace("₹", "").replace("Rs.", "").replace("INR", "").strip()
    if not s:
        return None
    try:
        return float(s)
    except ValueError:
        return None


def _parse_int(val: Any) -> int | None:
    f = _parse_float(val)
    if f is None:
        return None
    return int(round(f))


def _load_dataframe(file_path: Path) -> pl.DataFrame:
    """High-speed Polars reader for CSV and Excel files."""
    ext = file_path.suffix.lower()
    if ext == ".csv":
        return pl.read_csv(
            file_path,
            infer_schema_length=0,  # Keep raw strings for strict validation & exact audit
            ignore_errors=True,
            truncate_ragged_lines=True,
        )
    if ext in {".xlsx", ".xls"}:
        if ext == ".xls":
            raise ValueError(
                "Legacy binary .xls format is not supported by openpyxl offline engine; please convert to .xlsx or .csv."
            )
        return pl.read_excel(file_path, engine="openpyxl", infer_schema_length=0)
    raise ValueError(f"Unsupported tabular format: {ext}")


def _get(row: dict[str, Any], mapping: dict[str, str], field: str) -> Any:
    col = mapping.get(field)
    if not col:
        return None
    return row.get(col)


def _infer_account_from_filename(filename: str) -> str:
    """Extract statement-level account number (9–18 digits) from filename when rows omit it."""
    m = re.search(r"(?<!\d)(\d{9,18})(?!\d)", filename or "")
    return m.group(1) if m else ""


def parse_evidence_file(
    db: Session,
    evidence: EvidenceFile,
    approved_by: str,
    custom_mapping: dict[str, str] | None = None,
    default_account_number: str | None = None,
) -> dict[str, Any]:
    """Parse an officer-approved CSV/Excel evidence file into deterministic SQL tables."""
    path = Path(evidence.file_path)
    if not path.exists():
        evidence.status = "FAILED"
        db.commit()
        raise FileNotFoundError(f"Source evidence file missing: {path}")

    # Re-verify read-only integrity against scan SHA-256
    current_sha = compute_sha256(path)
    if current_sha != evidence.sha256:
        evidence.status = "FAILED"
        db.commit()
        raise ValueError(
            f"INTEGRITY ALERT: SHA-256 mismatch for {evidence.source_file}! "
            f"Expected {evidence.sha256[:16]}..., got {current_sha[:16]}..."
        )

    df = _load_dataframe(path)
    headers = list(df.columns)
    file_type = evidence.file_type.upper()

    mapping, sig, reused = _resolve_or_learn_mapping(
        db=db,
        headers=headers,
        file_type=file_type,
        filename=evidence.source_file,
        custom_mapping=custom_mapping,
    )

    # Clear previous rows for this evidence file on explicit re-parse
    if file_type == "CDR":
        db.query(CDRRecord).filter(CDRRecord.evidence_file_id == evidence.id).delete()
    elif file_type == "IPDR":
        db.query(IPDRRecord).filter(IPDRRecord.evidence_file_id == evidence.id).delete()
    elif file_type == "BANK":
        db.query(BankTransaction).filter(BankTransaction.evidence_file_id == evidence.id).delete()
    elif file_type == "CAF":
        db.query(CAFRecord).filter(CAFRecord.evidence_file_id == evidence.id).delete()
    db.flush()

    rows = df.to_dicts()
    rejected: list[dict[str, Any]] = []
    batch: list[dict[str, Any]] = []
    ingested = 0
    BATCH_SIZE = 5000

    target_model = {
        "CDR": CDRRecord,
        "IPDR": IPDRRecord,
        "BANK": BankTransaction,
        "CAF": CAFRecord,
    }.get(file_type)

    def _flush_batch() -> None:
        if batch and target_model is not None:
            db.execute(insert(target_model), batch)
            batch.clear()

    # Pre-resolve canonical -> source column names once for fast tight-loop extraction
    c_calling = mapping.get("calling_number")
    c_called = mapping.get("called_number")
    c_call_dt = mapping.get("call_datetime")
    c_call_date = mapping.get("call_date")
    c_call_time = mapping.get("call_time")
    c_dur = mapping.get("duration_sec")
    c_call_type = mapping.get("call_type")
    c_imei = mapping.get("imei")
    c_imsi = mapping.get("imsi")
    c_cell_id = mapping.get("cell_id")
    c_tower = mapping.get("tower_location")
    c_circle = mapping.get("roaming_circle")

    ev_case_id = evidence.case_id
    ev_id = evidence.id
    ev_source = evidence.source_file
    ev_sha = evidence.sha256
    inferred_bank = _infer_provider(ev_source, headers)
    inferred_acct = _clean_str(default_account_number) or _infer_account_from_filename(ev_source)

    for idx, row in enumerate(rows, start=2):  # Row 1 is CSV header; data starts at row 2
        raw_clean = {k: _clean_str(v) for k, v in row.items()}
        raw_json = json.dumps(raw_clean, ensure_ascii=False)

        if file_type == "CDR":
            calling = _clean_phone(row.get(c_calling) if c_calling else None)
            called = _clean_phone(row.get(c_called) if c_called else None)
            dt_raw = row.get(c_call_dt) if c_call_dt else None
            if not dt_raw and c_call_date and row.get(c_call_date):
                dt_raw = f"{_clean_str(row.get(c_call_date))} {_clean_str(row.get(c_call_time) if c_call_time else '')}".strip()
            call_dt = _parse_dt(dt_raw)
            dur_raw = row.get(c_dur) if c_dur else None
            dur = _parse_int(dur_raw)

            reasons = []
            if not calling or len(re.sub(r"\D", "", calling)) < 7:
                reasons.append("Invalid or missing calling_number")
            if not called or len(re.sub(r"\D", "", called)) < 7:
                reasons.append("Invalid or missing called_number")
            if call_dt is None:
                reasons.append(f"Unparseable call_datetime: '{_clean_str(dt_raw)}'")
            if dur is None or dur < 0:
                reasons.append(f"Invalid duration_sec: '{_clean_str(dur_raw)}'")

            if reasons:
                rejected.append({"row_number": idx, "reasons": reasons, "raw": raw_clean})
                continue

            batch.append(
                {
                    "case_id": ev_case_id,
                    "evidence_file_id": ev_id,
                    "source_file": ev_source,
                    "row_number": idx,
                    "sha256": ev_sha,
                    "calling_number": calling,
                    "called_number": called,
                    "call_type": _clean_str(row.get(c_call_type) if c_call_type else None) or "VOICE",
                    "call_datetime": call_dt,
                    "duration_sec": dur,
                    "imei": _clean_str(row.get(c_imei) if c_imei else None),
                    "imsi": _clean_str(row.get(c_imsi) if c_imsi else None),
                    "cell_id": _clean_str(row.get(c_cell_id) if c_cell_id else None),
                    "tower_location": _clean_str(row.get(c_tower) if c_tower else None),
                    "roaming_circle": _clean_str(row.get(c_circle) if c_circle else None),
                    "raw_json": raw_json,
                }
            )
            ingested += 1
            if len(batch) >= BATCH_SIZE:
                _flush_batch()

        elif file_type == "IPDR":
            sub = _clean_phone(_get(row, mapping, "subscriber_number"))
            pub_ip = _clean_str(_get(row, mapping, "public_ip"))
            start_dt = _parse_dt(_get(row, mapping, "start_time"))
            end_dt = _parse_dt(_get(row, mapping, "end_time"))

            reasons = []
            if not pub_ip:
                reasons.append("Missing public_ip")
            if start_dt is None:
                reasons.append(f"Unparseable start_time: '{_clean_str(_get(row, mapping, 'start_time'))}'")
            if reasons:
                rejected.append({"row_number": idx, "reasons": reasons, "raw": raw_clean})
                continue

            batch.append(
                {
                    "case_id": ev_case_id,
                    "evidence_file_id": ev_id,
                    "source_file": ev_source,
                    "row_number": idx,
                    "sha256": ev_sha,
                    "subscriber_number": sub,
                    "private_ip": _clean_str(_get(row, mapping, "private_ip")),
                    "public_ip": pub_ip,
                    "port": _parse_int(_get(row, mapping, "port")) or 0,
                    "dest_ip": _clean_str(_get(row, mapping, "dest_ip")),
                    "dest_port": _parse_int(_get(row, mapping, "dest_port")) or 0,
                    "protocol": _clean_str(_get(row, mapping, "protocol")) or "TCP",
                    "start_time": start_dt,
                    "end_time": end_dt,
                    "bytes_up": _parse_int(_get(row, mapping, "bytes_up")) or 0,
                    "bytes_down": _parse_int(_get(row, mapping, "bytes_down")) or 0,
                    "cell_id": _clean_str(_get(row, mapping, "cell_id")),
                    "raw_json": raw_json,
                }
            )
            ingested += 1
            if len(batch) >= BATCH_SIZE:
                _flush_batch()

        elif file_type == "BANK":
            acct = _clean_str(_get(row, mapping, "account_number")) or inferred_acct
            bank_name_val = _clean_str(_get(row, mapping, "bank_name")) or inferred_bank
            txn_dt = _parse_dt(_get(row, mapping, "txn_datetime"))
            raw_type = _clean_str(_get(row, mapping, "txn_type")).upper()
            amt = _parse_float(_get(row, mapping, "amount"))

            if amt is None:
                cr = _parse_float(_get(row, mapping, "credit_amount"))
                dr = _parse_float(_get(row, mapping, "debit_amount"))
                if cr is not None and cr > 0:
                    amt = cr
                    raw_type = "CREDIT"
                elif dr is not None and dr > 0:
                    amt = dr
                    raw_type = "DEBIT"

            txn_type = "CREDIT" if raw_type in {"CR", "CREDIT", "DEP", "DEPOSIT", "INWARD"} else (
                "DEBIT" if raw_type in {"DR", "DEBIT", "WDL", "WITHDRAWAL", "OUTWARD"} else raw_type
            )

            reasons = []
            if not acct:
                reasons.append("Missing account_number")
            if txn_dt is None:
                reasons.append(f"Unparseable txn_datetime: '{_clean_str(_get(row, mapping, 'txn_datetime'))}'")
            if amt is None or amt <= 0:
                reasons.append(f"Invalid or non-positive amount: '{_clean_str(_get(row, mapping, 'amount'))}'")
            if txn_type not in {"CREDIT", "DEBIT"}:
                reasons.append(f"Invalid txn_type: '{raw_type}' (expected CREDIT/DEBIT)")

            if reasons:
                rejected.append({"row_number": idx, "reasons": reasons, "raw": raw_clean})
                continue

            batch.append(
                {
                    "case_id": ev_case_id,
                    "evidence_file_id": ev_id,
                    "source_file": ev_source,
                    "row_number": idx,
                    "sha256": ev_sha,
                    "account_number": acct,
                    "account_holder": _clean_str(_get(row, mapping, "account_holder")),
                    "bank_name": bank_name_val,
                    "ifsc": _clean_str(_get(row, mapping, "ifsc")),
                    "txn_datetime": txn_dt,
                    "txn_type": txn_type,
                    "amount": amt,
                    "balance_after": _parse_float(_get(row, mapping, "balance_after")),
                    "counterparty_account": _clean_str(_get(row, mapping, "counterparty_account")),
                    "counterparty_name": _clean_str(_get(row, mapping, "counterparty_name")),
                    "utr_ref": _clean_str(_get(row, mapping, "utr_ref")),
                    "channel": _clean_str(_get(row, mapping, "channel")),
                    "narration": _clean_str(_get(row, mapping, "narration")),
                    "raw_json": raw_json,
                }
            )
            ingested += 1
            if len(batch) >= BATCH_SIZE:
                _flush_batch()

        elif file_type == "CAF":
            phone = _clean_phone(_get(row, mapping, "phone_number"))
            if not phone:
                rejected.append({"row_number": idx, "reasons": ["Missing phone_number"], "raw": raw_clean})
                continue
            batch.append(
                {
                    "case_id": ev_case_id,
                    "evidence_file_id": ev_id,
                    "source_file": ev_source,
                    "row_number": idx,
                    "sha256": ev_sha,
                    "phone_number": phone,
                    "subscriber_name": _clean_str(_get(row, mapping, "subscriber_name")),
                    "father_or_spouse": _clean_str(_get(row, mapping, "father_or_spouse")),
                    "dob": _clean_str(_get(row, mapping, "dob")),
                    "address": _clean_str(_get(row, mapping, "address")),
                    "id_type": _clean_str(_get(row, mapping, "id_type")),
                    "id_number": _clean_str(_get(row, mapping, "id_number")),
                    "activation_date": _clean_str(_get(row, mapping, "activation_date")),
                    "circle": _clean_str(_get(row, mapping, "circle")),
                    "operator": _clean_str(_get(row, mapping, "operator")),
                    "imei": _clean_str(_get(row, mapping, "imei")),
                    "extraction_method": "CSV",
                    "confidence": 1.0,
                    "low_confidence_flag": False,
                    "review_status": "APPROVED",
                    "raw_json": raw_json,
                }
            )
            ingested += 1
            if len(batch) >= BATCH_SIZE:
                _flush_batch()
        else:
            rejected.append({"row_number": idx, "reasons": [f"Unsupported file_type '{file_type}'"], "raw": raw_clean})

    _flush_batch()

    evidence.total_rows = len(rows)
    evidence.ingested_rows = ingested
    evidence.rejected_rows_count = len(rejected)
    evidence.rejected_rows_json = json.dumps(rejected, ensure_ascii=False)
    evidence.column_mapping_json = json.dumps(mapping, ensure_ascii=False)
    evidence.header_signature = sig
    evidence.status = "PARSED"
    evidence.approved_by = approved_by
    evidence.approved_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(evidence)

    return {
        "evidence_id": evidence.id,
        "source_file": evidence.source_file,
        "file_type": file_type,
        "sha256": evidence.sha256,
        "status": evidence.status,
        "total_rows": evidence.total_rows,
        "ingested_rows": evidence.ingested_rows,
        "rejected_rows_count": evidence.rejected_rows_count,
        "rejected_rows": rejected,
        "header_signature": sig,
        "fingerprint_reused": reused,
        "column_mapping": mapping,
    }


def _extract_caf_fields_from_text(text: str) -> tuple[dict[str, Any], dict[str, float], list[dict[str, Any]]]:
    """Deterministic regex extraction + per-field confidence scoring for scanned CAF PDFs."""
    patterns: dict[str, str] = {
        "phone_number": r"(?:Mobile|MSISDN|Phone)\s*(?:No\.?|Number)?\s*[:\-]\s*(\+?91[-\s]?)?(\d{10})",
        "subscriber_name": r"(?:Subscriber\s*Name|Name)\s*[:\-]\s*([^\n]+)",
        "father_or_spouse": r"(?:Father|Spouse|S/O|W/O|Guardian)\s*(?:Name)?\s*[:\-]\s*([^\n]+)",
        "dob": r"(?:Date\s*of\s*Birth|DOB)\s*[:\-]\s*([^\n]+)",
        "address": r"(?:Address|Permanent\s*Address)\s*[:\-]\s*([^\n]+)",
        "id_type": r"(?:ID\s*Type|POI\s*Type|Document)\s*[:\-]\s*([^\n]+)",
        "id_number": r"(?:ID\s*Number|ID\s*No\.?|Aadhaar|POI\s*No\.?)\s*[:\-]\s*([^\n]+)",
        "activation_date": r"(?:Activation\s*Date|DOA)\s*[:\-]\s*([^\n]+)",
        "circle": r"(?:Circle|LSA)\s*[:\-]\s*([^\n]+)",
        "operator": r"(?:Operator|TSP|Service\s*Provider)\s*[:\-]\s*([^\n]+)",
        "imei": r"(?:IMEI)\s*(?:No\.?)?\s*[:\-]\s*(\d{14,16}|[0-9\*\?\~]{10,16})",
    }

    extracted: dict[str, Any] = {}
    confidences: dict[str, float] = {}
    low_flags: list[dict[str, Any]] = []

    for field, pat in patterns.items():
        m = re.search(pat, text, flags=re.IGNORECASE)
        if not m:
            extracted[field] = ""
            confidences[field] = 0.0
            low_flags.append({"field": field, "value": "", "confidence": 0.0, "reason": "Field not detected in OCR output"})
            continue

        val = m.group(2) if (field == "phone_number" and m.lastindex and m.lastindex >= 2) else m.group(1)
        val = val.strip()
        # Penalize fields containing blur/uncertainty markers (?, *, ~, [ILLEGIBLE], [BLUR])
        conf = 0.96
        reason = ""
        if any(tok in val for tok in ("?", "*", "~", "ILLEGIBLE", "SMUDGED", "LOW-CONF", "[UNCLEAR]")):
            conf = 0.54
            reason = "Contains ambiguous/smudged characters requiring officer visual verification"
        elif field == "address" and len(val) < 12:
            conf = 0.72
            reason = "Address appears truncated or incomplete"
        elif field == "id_number" and len(re.sub(r"\W", "", val)) < 6:
            conf = 0.68
            reason = "ID number shorter than standard format"
        elif field == "imei" and not re.fullmatch(r"\d{15}", val):
            conf = 0.61
            reason = "IMEI is not a standard 15-digit numeric string"

        extracted[field] = val
        confidences[field] = conf
        if conf < 0.85:
            low_flags.append({"field": field, "value": val, "confidence": conf, "reason": reason})

    return extracted, confidences, low_flags


def run_local_ocr_on_pdf(db: Session, evidence: EvidenceFile) -> dict[str, Any]:
    """IO-initiated local PDF OCR using PyMuPDF (+ optional local Tesseract if installed).
    Never auto-ingests low-confidence fields without officer review!
    """
    import pymupdf as fitz  # PyMuPDF

    path = Path(evidence.file_path)
    if not path.exists() or path.suffix.lower() != ".pdf":
        raise FileNotFoundError(f"CAF PDF not found: {path}")

    current_sha = compute_sha256(path)
    if current_sha != evidence.sha256:
        raise ValueError(f"INTEGRITY ALERT: SHA-256 mismatch for {evidence.source_file}")

    doc = fitz.open(path)
    pages_text: list[str] = []
    engine_used = "PyMuPDF-LocalTextLayer"

    for page in doc:
        txt = page.get_text("text") or ""
        pages_text.append(txt)

    full_text = "\n".join(pages_text).strip()

    # Optional local Tesseract fallback for pure image-scanned PDFs
    if len(full_text) < 40 and shutil.which("tesseract"):
        try:
            import pytesseract
            from PIL import Image
            import io

            ocr_pages = []
            for page in doc:
                pix = page.get_pixmap(dpi=200)
                img = Image.open(io.BytesIO(pix.tobytes("png")))
                ocr_pages.append(pytesseract.image_to_string(img))
            full_text = "\n".join(ocr_pages).strip()
            engine_used = "PyMuPDF+Tesseract-Local"
        except Exception:
            engine_used = "PyMuPDF-LocalTextLayer (Tesseract unavailable)"

    doc.close()

    extracted, confidences, low_flags = _extract_caf_fields_from_text(full_text)

    # Check if the PDF itself contains an explicit smudged/low-confidence annotation note
    if "low-confidence" in full_text.lower() or "smudged" in full_text.lower():
        for field in ("address", "id_number"):
            if confidences.get(field, 0) > 0.78 and any(
                marker in extracted.get(field, "").lower() for marker in ("smudged", "?", "*", "unclear", "blur")
            ):
                confidences[field] = 0.58

    non_zero = [v for v in confidences.values() if v > 0]
    overall_conf = round(sum(non_zero) / len(non_zero), 3) if non_zero else 0.0

    ocr_payload = {
        "fields": extracted,
        "confidences": confidences,
        "raw_text": full_text[:6000],
        "engine": engine_used,
        "page_count": len(pages_text),
    }

    evidence.ocr_result_json = json.dumps(ocr_payload, ensure_ascii=False)
    evidence.ocr_confidence = overall_conf
    evidence.ocr_low_confidence_flags_json = json.dumps(low_flags, ensure_ascii=False)
    evidence.ocr_engine = engine_used
    evidence.status = "OCR_REVIEW"
    db.commit()
    db.refresh(evidence)

    return {
        "evidence_id": evidence.id,
        "source_file": evidence.source_file,
        "sha256": evidence.sha256,
        "status": evidence.status,
        "engine": engine_used,
        "overall_confidence": overall_conf,
        "fields": extracted,
        "confidences": confidences,
        "low_confidence_flags": low_flags,
        "requires_officer_review": len(low_flags) > 0,
        "message": (
            "Local OCR complete. Low-confidence fields flagged — officer must verify/correct before confirming CAF ingestion."
            if low_flags
            else "Local OCR complete. Review extracted fields and confirm CAF ingestion."
        ),
    }


def approve_and_ingest_ocr_caf(
    db: Session,
    evidence: EvidenceFile,
    verified_fields: dict[str, str],
    approved_by: str,
) -> dict[str, Any]:
    """Commit officer-reviewed OCR fields into caf_records."""
    db.query(CAFRecord).filter(CAFRecord.evidence_file_id == evidence.id).delete()
    low_flags = json.loads(evidence.ocr_low_confidence_flags_json or "[]")
    conf = evidence.ocr_confidence if evidence.ocr_confidence is not None else 0.9

    rec = CAFRecord(
        case_id=evidence.case_id,
        evidence_file_id=evidence.id,
        source_file=evidence.source_file,
        row_number=1,
        sha256=evidence.sha256,
        phone_number=_clean_phone(verified_fields.get("phone_number", "")),
        subscriber_name=_clean_str(verified_fields.get("subscriber_name", "")),
        father_or_spouse=_clean_str(verified_fields.get("father_or_spouse", "")),
        dob=_clean_str(verified_fields.get("dob", "")),
        address=_clean_str(verified_fields.get("address", "")),
        id_type=_clean_str(verified_fields.get("id_type", "")),
        id_number=_clean_str(verified_fields.get("id_number", "")),
        activation_date=_clean_str(verified_fields.get("activation_date", "")),
        circle=_clean_str(verified_fields.get("circle", "")),
        operator=_clean_str(verified_fields.get("operator", "")),
        imei=_clean_str(verified_fields.get("imei", "")),
        extraction_method=evidence.ocr_engine or "LOCAL_OCR",
        confidence=conf,
        low_confidence_flag=len(low_flags) > 0,
        review_status="IO_VERIFIED",
        raw_json=json.dumps(verified_fields, ensure_ascii=False),
    )
    db.add(rec)
    evidence.total_rows = 1
    evidence.ingested_rows = 1
    evidence.rejected_rows_count = 0
    evidence.status = "PARSED"
    evidence.approved_by = approved_by
    evidence.approved_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(rec)

    return {
        "evidence_id": evidence.id,
        "caf_record_id": rec.id,
        "source_file": evidence.source_file,
        "sha256": evidence.sha256,
        "phone_number": rec.phone_number,
        "subscriber_name": rec.subscriber_name,
        "review_status": rec.review_status,
        "status": evidence.status,
    }
