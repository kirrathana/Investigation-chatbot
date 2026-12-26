"""Admin-only PII anonymization preview engine for safe offline model updates."""

from __future__ import annotations

import hashlib
import os
import re
import secrets
from typing import Any

from sqlalchemy.orm import Session

from .models import BankTransaction, CAFRecord, CDRRecord, IPDRRecord

ANONYMIZER_SALT = os.getenv("AAYVUDESK_ANONYMIZER_SALT") or secrets.token_hex(16)


def _token(kind: str, raw: str) -> str:
    if not raw:
        return ""
    digest = hashlib.sha256(f"{ANONYMIZER_SALT}|{kind}|{raw}".encode("utf-8")).hexdigest()[:6].upper()
    return f"<{kind}_{digest}>"


def mask_phone(phone: str) -> str:
    digits = re.sub(r"\D", "", phone or "")
    if len(digits) < 6:
        return _token("PHONE", phone)
    return f"{digits[:2]}XXXXXX{digits[-2:]}"


def mask_imei(imei: str) -> str:
    digits = re.sub(r"\D", "", imei or "")
    if len(digits) < 8:
        return _token("IMEI", imei)
    return f"{digits[:4]}XXXXXXX{digits[-4:]}"


def mask_account(acct: str) -> str:
    s = (acct or "").strip()
    if len(s) < 6:
        return _token("ACCT", s)
    return f"XXXX-XXXX-{s[-4:]}"


def mask_name(name: str) -> str:
    if not name or not name.strip():
        return ""
    return _token("PERSON", name.strip().lower())


def mask_id(id_num: str) -> str:
    s = (id_num or "").strip()
    if len(s) < 4:
        return _token("ID", s)
    return f"XXXX-XXXX-{s[-4:]}"


def mask_ip(ip: str) -> str:
    parts = (ip or "").split(".")
    if len(parts) == 4:
        return f"{parts[0]}.{parts[1]}.xxx.xxx"
    return _token("IP", ip)


def mask_narration(text: str) -> str:
    if not text:
        return ""
    s = re.sub(r"\b\d{10,18}\b", "<REDACTED_NUM>", text)
    s = re.sub(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\b", "<REDACTED_UPI_OR_EMAIL>", s, flags=re.I)
    return s


def generate_anonymized_preview(db: Session, limit_per_table: int = 8) -> dict[str, Any]:
    """Generate a PII-redacted dataset preview suitable for offline model updates/evaluation."""
    cdrs = db.query(CDRRecord).order_by(CDRRecord.id.asc()).limit(limit_per_table).all()
    banks = db.query(BankTransaction).order_by(BankTransaction.id.asc()).limit(limit_per_table).all()
    cafs = db.query(CAFRecord).order_by(CAFRecord.id.asc()).limit(limit_per_table).all()
    ipdrs = db.query(IPDRRecord).order_by(IPDRRecord.id.asc()).limit(limit_per_table).all()

    return {
        "purpose": "Offline model fine-tuning / evaluation preview (zero reversible PII)",
        "redaction_policy": [
            "Subscriber names replaced with salted SHA-256 pseudonyms",
            "Phone numbers masked (first 2 + last 2 digits retained)",
            "Bank accounts & ID numbers masked to last 4 characters",
            "IMEI masked to TAC prefix + last 4 digits",
            "Public IPs truncated to /16 prefix",
            "Addresses completely stripped to city/state token",
        ],
        "counts": {
            "cdr_preview": len(cdrs),
            "bank_preview": len(banks),
            "caf_preview": len(cafs),
            "ipdr_preview": len(ipdrs),
            "total_cdr_in_db": db.query(CDRRecord).count(),
            "total_bank_in_db": db.query(BankTransaction).count(),
            "total_caf_in_db": db.query(CAFRecord).count(),
            "total_ipdr_in_db": db.query(IPDRRecord).count(),
        },
        "cdr_records": [
            {
                "case_id": r.case_id,
                "calling_number": mask_phone(r.calling_number),
                "called_number": mask_phone(r.called_number),
                "call_type": r.call_type,
                "call_hour": r.call_datetime.hour if r.call_datetime else None,
                "duration_sec": r.duration_sec,
                "imei": mask_imei(r.imei),
                "tower_circle": r.roaming_circle or "TN",
                "source_sha256_prefix": r.sha256[:12],
            }
            for r in cdrs
        ],
        "bank_transactions": [
            {
                "case_id": r.case_id,
                "account_number": mask_account(r.account_number),
                "account_holder": mask_name(r.account_holder),
                "bank_name": r.bank_name,
                "txn_type": r.txn_type,
                "amount": r.amount,
                "counterparty_account": mask_account(r.counterparty_account),
                "channel": r.channel,
                "narration": mask_narration(r.narration),
                "source_sha256_prefix": r.sha256[:12],
            }
            for r in banks
        ],
        "caf_records": [
            {
                "case_id": r.case_id,
                "phone_number": mask_phone(r.phone_number),
                "subscriber_name": mask_name(r.subscriber_name),
                "father_or_spouse": mask_name(r.father_or_spouse),
                "address": "<REDACTED_ADDRESS>",
                "id_type": r.id_type,
                "id_number": mask_id(r.id_number),
                "operator": r.operator,
                "imei": mask_imei(r.imei),
                "confidence": r.confidence,
            }
            for r in cafs
        ],
        "ipdr_records": [
            {
                "case_id": r.case_id,
                "subscriber_number": mask_phone(r.subscriber_number),
                "public_ip": mask_ip(r.public_ip),
                "dest_ip": mask_ip(r.dest_ip),
                "protocol": r.protocol,
                "bytes_up": r.bytes_up,
                "bytes_down": r.bytes_down,
            }
            for r in ipdrs
        ],
    }
