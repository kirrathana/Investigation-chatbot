"""SQLAlchemy ORM models for AayvuDesk AI."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
    event,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .database import Base


def utcnow() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    full_name: Mapped[str] = mapped_column(String(128), nullable=False)
    badge_id: Mapped[str] = mapped_column(String(64), nullable=False)
    station: Mapped[str] = mapped_column(String(128), nullable=False)
    role: Mapped[str] = mapped_column(String(16), nullable=False)  # "IO" or "ADMIN"
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    is_locked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    last_active_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class Case(Base):
    __tablename__ = "cases"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    case_number: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    fir_number: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    police_station: Mapped[str] = mapped_column(String(128), nullable=False, default="Chennai Cyber Crime PS")
    district: Mapped[str] = mapped_column(String(64), nullable=False, default="Chennai")
    crime_type: Mapped[str] = mapped_column(String(128), nullable=False, default="Cyber Financial Fraud")
    amount_lost_inr: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    complainant_name: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="OPEN")
    summary: Mapped[str] = mapped_column(Text, nullable=False, default="")
    source_folder: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_by: Mapped[str] = mapped_column(String(64), nullable=False, default="io_chennai")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    evidence_files: Mapped[list["EvidenceFile"]] = relationship(
        back_populates="case", cascade="all, delete-orphan"
    )


class EvidenceFile(Base):
    __tablename__ = "evidence_files"
    __table_args__ = (UniqueConstraint("case_id", "sha256", "file_path", name="uq_case_sha_path"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("cases.id", ondelete="CASCADE"), index=True, nullable=False)
    source_file: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    file_path: Mapped[str] = mapped_column(Text, nullable=False)  # Read-only reference path
    file_type: Mapped[str] = mapped_column(String(32), nullable=False, default="UNKNOWN")  # CDR/IPDR/CAF/BANK
    file_ext: Mapped[str] = mapped_column(String(16), nullable=False, default="")
    file_size_bytes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    file_mtime_utc: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    sha256: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="SCANNED")
    # SCANNED | APPROVED | PARSED | FAILED | OCR_REVIEW
    total_rows: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    ingested_rows: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    rejected_rows_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    rejected_rows_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    column_mapping_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    header_signature: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    ocr_result_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    ocr_confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    ocr_low_confidence_flags_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    ocr_engine: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    approved_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    scanned_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    case: Mapped["Case"] = relationship(back_populates="evidence_files")


class CDRRecord(Base):
    __tablename__ = "cdr_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("cases.id", ondelete="CASCADE"), index=True, nullable=False)
    evidence_file_id: Mapped[int] = mapped_column(
        ForeignKey("evidence_files.id", ondelete="CASCADE"), index=True, nullable=False
    )
    source_file: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    row_number: Mapped[int] = mapped_column(Integer, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False, index=True)

    calling_number: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    called_number: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    call_type: Mapped[str] = mapped_column(String(32), nullable=False, default="VOICE")
    call_datetime: Mapped[datetime] = mapped_column(DateTime(timezone=False), index=True, nullable=False)
    duration_sec: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    imei: Mapped[str] = mapped_column(String(32), index=True, nullable=False, default="")
    imsi: Mapped[str] = mapped_column(String(32), index=True, nullable=False, default="")
    cell_id: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    tower_location: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    roaming_circle: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    raw_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")


class IPDRRecord(Base):
    __tablename__ = "ipdr_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("cases.id", ondelete="CASCADE"), index=True, nullable=False)
    evidence_file_id: Mapped[int] = mapped_column(
        ForeignKey("evidence_files.id", ondelete="CASCADE"), index=True, nullable=False
    )
    source_file: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    row_number: Mapped[int] = mapped_column(Integer, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False, index=True)

    subscriber_number: Mapped[str] = mapped_column(String(32), index=True, nullable=False, default="")
    private_ip: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    public_ip: Mapped[str] = mapped_column(String(64), index=True, nullable=False, default="")
    port: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    dest_ip: Mapped[str] = mapped_column(String(64), index=True, nullable=False, default="")
    dest_port: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    protocol: Mapped[str] = mapped_column(String(16), nullable=False, default="TCP")
    start_time: Mapped[datetime] = mapped_column(DateTime(timezone=False), index=True, nullable=False)
    end_time: Mapped[datetime | None] = mapped_column(DateTime(timezone=False), nullable=True)
    bytes_up: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    bytes_down: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    cell_id: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    raw_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")


class CAFRecord(Base):
    __tablename__ = "caf_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("cases.id", ondelete="CASCADE"), index=True, nullable=False)
    evidence_file_id: Mapped[int] = mapped_column(
        ForeignKey("evidence_files.id", ondelete="CASCADE"), index=True, nullable=False
    )
    source_file: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    row_number: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False, index=True)

    phone_number: Mapped[str] = mapped_column(String(32), index=True, nullable=False, default="")
    subscriber_name: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    father_or_spouse: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    dob: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    address: Mapped[str] = mapped_column(Text, nullable=False, default="")
    id_type: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    id_number: Mapped[str] = mapped_column(String(64), index=True, nullable=False, default="")
    activation_date: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    circle: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    operator: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    imei: Mapped[str] = mapped_column(String(32), index=True, nullable=False, default="")
    extraction_method: Mapped[str] = mapped_column(String(32), nullable=False, default="CSV")
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=1.0)
    low_confidence_flag: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    review_status: Mapped[str] = mapped_column(String(32), nullable=False, default="APPROVED")
    raw_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")


class BankTransaction(Base):
    __tablename__ = "bank_transactions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("cases.id", ondelete="CASCADE"), index=True, nullable=False)
    evidence_file_id: Mapped[int] = mapped_column(
        ForeignKey("evidence_files.id", ondelete="CASCADE"), index=True, nullable=False
    )
    source_file: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    row_number: Mapped[int] = mapped_column(Integer, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False, index=True)

    account_number: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    account_holder: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    bank_name: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    ifsc: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    txn_datetime: Mapped[datetime] = mapped_column(DateTime(timezone=False), index=True, nullable=False)
    txn_type: Mapped[str] = mapped_column(String(16), index=True, nullable=False)  # CREDIT | DEBIT
    amount: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    balance_after: Mapped[float | None] = mapped_column(Float, nullable=True)
    counterparty_account: Mapped[str] = mapped_column(String(64), index=True, nullable=False, default="")
    counterparty_name: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    utr_ref: Mapped[str] = mapped_column(String(64), index=True, nullable=False, default="")
    channel: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    narration: Mapped[str] = mapped_column(Text, nullable=False, default="")
    raw_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")


class LayoutFingerprint(Base):
    __tablename__ = "layout_fingerprints"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    header_signature: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    file_type: Mapped[str] = mapped_column(String(32), nullable=False)
    provider_hint: Mapped[str] = mapped_column(String(64), nullable=False, default="GENERIC")
    raw_headers_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    column_mapping_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    hit_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class AuditLog(Base):
    """Append-only tamper-evident forensic audit log with SHA-256 hash chaining."""

    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True, nullable=False)
    actor_username: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    actor_role: Mapped[str] = mapped_column(String(16), nullable=False)
    action: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    case_id: Mapped[int | None] = mapped_column(Integer, index=True, nullable=True)
    target_ref: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="SUCCESS")
    details_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    ip_address: Mapped[str] = mapped_column(String(64), nullable=False, default="127.0.0.1")
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False, default="GENESIS")
    entry_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)


# Enforce append-only semantics at the ORM event layer
@event.listens_for(AuditLog, "before_update")
def _prevent_audit_update(_mapper, _connection, _target):  # type: ignore[no-untyped-def]
    raise RuntimeError("AuditLog is strictly append-only and cannot be modified.")


@event.listens_for(AuditLog, "before_delete")
def _prevent_audit_delete(_mapper, _connection, _target):  # type: ignore[no-untyped-def]
    raise RuntimeError("AuditLog is strictly append-only and cannot be deleted.")


class ChatMessage(Base):
    """Strictly isolated per case_id chat history."""

    __tablename__ = "chat_messages"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("cases.id", ondelete="CASCADE"), index=True, nullable=False)
    role: Mapped[str] = mapped_column(String(16), nullable=False)  # "user" | "assistant"
    content: Mapped[str] = mapped_column(Text, nullable=False)
    language: Mapped[str] = mapped_column(String(8), nullable=False, default="en")  # "en" | "ta"
    intent: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    tool_used: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    is_advisory: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    citations_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    findings_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    created_by: Mapped[str] = mapped_column(String(64), nullable=False, default="io_chennai")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class GeneratedNotice(Base):
    __tablename__ = "generated_notices"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("cases.id", ondelete="CASCADE"), index=True, nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    notice_type: Mapped[str] = mapped_column(String(32), nullable=False)  # TELECOM_CDR | BANK_FREEZE
    recipient_entity: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    recipient_email: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    docx_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    docx_path: Mapped[str] = mapped_column(Text, nullable=False)
    docx_sha256: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    email_draft_text: Mapped[str] = mapped_column(Text, nullable=False, default="")
    missing_fields_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    payload_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    created_by: Mapped[str] = mapped_column(String(64), nullable=False, default="io_chennai")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
