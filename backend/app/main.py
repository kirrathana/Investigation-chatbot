"""AayvuDesk AI — FastAPI offline server strictly bound to 127.0.0.1:8000."""

from __future__ import annotations

import csv
import io
import json
import os
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Query, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy import desc
from sqlalchemy.orm import Session

from .agent.router import route_and_execute
from .anonymizer import generate_anonymized_preview
from .audit import log_audit, verify_audit_chain
from .auth import (
    INACTIVITY_LOCK_MINUTES,
    create_access_token,
    get_current_user,
    get_current_user_allow_locked,
    require_admin,
    require_io,
    seed_default_users,
    verify_password,
)
from .database import DB_BACKEND, SessionLocal, get_db, init_db
from .docs.compiler import compile_section_94_notice
from .ingestion.parsers import (
    approve_and_ingest_ocr_caf,
    parse_evidence_file,
    run_local_ocr_on_pdf,
)
from .ingestion.scanner import scan_folder_readonly
from .models import (
    AuditLog,
    BankTransaction,
    CAFRecord,
    CDRRecord,
    Case,
    ChatMessage,
    EvidenceFile,
    GeneratedNotice,
    IPDRRecord,
    LayoutFingerprint,
    User,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
FRONTEND_DIR = PROJECT_ROOT / "frontend"
TEST_DATA_CASES_DIR = PROJECT_ROOT / "test_data" / "cases"


def _seed_demo_cases(db: Session) -> None:
    """Register the two linked synthetic TN Police cases (does NOT auto-ingest files!)."""
    if db.query(Case).count() > 0:
        return

    case_a_folder = str((TEST_DATA_CASES_DIR / "Case_A_Chennai_TaskFraud").resolve())
    case_b_folder = str((TEST_DATA_CASES_DIR / "Case_B_Coimbatore_KYCFraud").resolve())

    c1 = Case(
        case_number="TN-CCW-2026-0142",
        title="Case A: Chennai Telegram Task Fraud (₹4.85L)",
        fir_number="FIR No. 142/2026",
        police_station="Chennai Central Cyber Crime PS",
        district="Chennai",
        crime_type="Task / Investment Fraud (UPI Layering)",
        amount_lost_inr=485000.0,
        complainant_name="S. Praveen Kumar",
        status="OPEN",
        summary=(
            "Complainant induced via Telegram part-time task channel to transfer ₹4,85,000 across "
            "three tranches. Suspect mobile & Airtel CDR, IPDR, HDFC/IOB mule statements, and CAF PDF "
            "staged in read-only intake folder awaiting IO confirmation."
        ),
        source_folder=case_a_folder,
        created_by="io_chennai",
    )
    c2 = Case(
        case_number="TN-CCW-2026-0189",
        title="Case B: Coimbatore Fake KYC / APK Fraud (₹3.20L)",
        fir_number="FIR No. 189/2026",
        police_station="Coimbatore City Cyber Crime PS",
        district="Coimbatore",
        crime_type="Fake Bank KYC / Phishing APK Fraud",
        amount_lost_inr=320000.0,
        complainant_name="L. Kavitha Devi",
        status="OPEN",
        summary=(
            "Victim received SMS warning of account suspension and installed a malicious KYC APK. "
            "₹3,20,000 debited rapidly into mule accounts. Jio CDR, IPDR, Bank CSV, and scanned CAF PDF "
            "staged in read-only folder awaiting IO confirmation."
        ),
        source_folder=case_b_folder,
        created_by="io_chennai",
    )
    db.add_all([c1, c2])
    db.commit()
    log_audit(
        db,
        actor_username="system",
        actor_role="SYSTEM",
        action="INITIAL_CASE_SEED",
        target_ref="Case A & Case B",
        details={
            "note": "Two synthetic cases registered. Zero files auto-ingested (Human-in-the-Loop enforced)."
        },
    )


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    with SessionLocal() as db:
        seed_default_users(db)
        _seed_demo_cases(db)
    yield


app = FastAPI(
    title="AayvuDesk AI — Offline Forensic Investigation Backend",
    description="100% air-gapped, localhost-only forensic copilot for Tamil Nadu Police Cyber Crime Wing.",
    version="1.0.0",
    lifespan=lifespan,
)

# Strictly localhost CORS only
app.add_middleware(
    CORSMiddleware,
    allow_origin_regex=r"^https?://(127\.0\.0\.1|localhost)(:\d+)?$",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ------------------------- Pydantic Schemas -------------------------

class LoginRequest(BaseModel):
    username: str
    password: str


class UnlockRequest(BaseModel):
    password: str


class CreateCaseRequest(BaseModel):
    case_number: str = Field(..., min_length=3, max_length=64)
    title: str = Field(..., min_length=3, max_length=255)
    fir_number: str = ""
    police_station: str = "Chennai Central Cyber Crime PS"
    district: str = "Chennai"
    crime_type: str = "Cyber Financial Fraud"
    amount_lost_inr: float = 0.0
    complainant_name: str = ""
    summary: str = ""
    source_folder: str = ""


class ScanFolderRequest(BaseModel):
    folder_path: str | None = None


class ApproveParseRequest(BaseModel):
    confirmed_by_io: bool = Field(..., description="Mandatory human-in-the-loop confirmation.")
    file_type_override: str | None = None
    custom_mapping: dict[str, str] | None = None
    default_account_number: str | None = None


class ApproveOCRRequest(BaseModel):
    confirmed_by_io: bool = Field(..., description="Mandatory officer review confirmation.")
    fields: dict[str, str]


class ChatRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=2000)
    language: str = "en"


class NoticeRequest(BaseModel):
    notice_type: str = "TELECOM_CDR"  # TELECOM_CDR | BANK_FREEZE
    recipient_entity: str = ""
    recipient_email: str = ""
    officer_name: str = "Insp. Karthikeyan R."
    officer_rank: str = "Inspector of Police"
    officer_phone: str = "044-23452000"
    officer_email: str = "insp.ccw.chennai@tnpolice.gov.in"
    target_identifiers: list[str] | None = None
    date_range: str = ""


# ------------------------- Helpers -------------------------

def _serialize_user(u: User) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    last = u.last_active_at
    if last and last.tzinfo is None:
        last = last.replace(tzinfo=timezone.utc)
    idle_sec = int((now - last).total_seconds()) if last else 0
    return {
        "id": u.id,
        "username": u.username,
        "full_name": u.full_name,
        "badge_id": u.badge_id,
        "station": u.station,
        "role": u.role,
        "is_locked": u.is_locked,
        "inactivity_lock_minutes": INACTIVITY_LOCK_MINUTES,
        "seconds_until_autolock": max(INACTIVITY_LOCK_MINUTES * 60 - idle_sec, 0),
    }


def _serialize_evidence(ev: EvidenceFile) -> dict[str, Any]:
    return {
        "id": ev.id,
        "case_id": ev.case_id,
        "source_file": ev.source_file,
        "file_path": ev.file_path,
        "file_type": ev.file_type,
        "file_ext": ev.file_ext,
        "file_size_bytes": ev.file_size_bytes,
        "file_mtime_utc": ev.file_mtime_utc,
        "sha256": ev.sha256,
        "status": ev.status,
        "total_rows": ev.total_rows,
        "ingested_rows": ev.ingested_rows,
        "rejected_rows_count": ev.rejected_rows_count,
        "header_signature": ev.header_signature,
        "column_mapping": json.loads(ev.column_mapping_json or "{}"),
        "ocr_confidence": ev.ocr_confidence,
        "ocr_engine": ev.ocr_engine,
        "ocr_low_confidence_flags": json.loads(ev.ocr_low_confidence_flags_json or "[]"),
        "ocr_result": json.loads(ev.ocr_result_json or "{}"),
        "approved_by": ev.approved_by,
        "approved_at": ev.approved_at.isoformat() if ev.approved_at else None,
        "scanned_at": ev.scanned_at.isoformat() if ev.scanned_at else None,
        "can_run_ocr": ev.file_ext == ".pdf",
        "can_approve_parse": ev.file_ext in {".csv", ".xlsx", ".xls"},
    }


def _serialize_case(c: Case, db: Session) -> dict[str, Any]:
    return {
        "id": c.id,
        "case_number": c.case_number,
        "title": c.title,
        "fir_number": c.fir_number,
        "police_station": c.police_station,
        "district": c.district,
        "crime_type": c.crime_type,
        "amount_lost_inr": c.amount_lost_inr,
        "complainant_name": c.complainant_name,
        "status": c.status,
        "summary": c.summary,
        "source_folder": c.source_folder,
        "created_at": c.created_at.isoformat(),
        "counts": {
            "evidence_files": db.query(EvidenceFile).filter(EvidenceFile.case_id == c.id).count(),
            "parsed_files": db.query(EvidenceFile).filter(EvidenceFile.case_id == c.id, EvidenceFile.status == "PARSED").count(),
            "cdr_rows": db.query(CDRRecord).filter(CDRRecord.case_id == c.id).count(),
            "ipdr_rows": db.query(IPDRRecord).filter(IPDRRecord.case_id == c.id).count(),
            "caf_rows": db.query(CAFRecord).filter(CAFRecord.case_id == c.id).count(),
            "bank_rows": db.query(BankTransaction).filter(BankTransaction.case_id == c.id).count(),
            "chat_messages": db.query(ChatMessage).filter(ChatMessage.case_id == c.id).count(),
            "notices": db.query(GeneratedNotice).filter(GeneratedNotice.case_id == c.id).count(),
        },
    }


# ------------------------- Health & Auth -------------------------

@app.get("/api/health")
def health_check() -> dict[str, Any]:
    return {
        "status": "ok",
        "app": "AayvuDesk AI",
        "version": "1.0.0",
        "bind": "127.0.0.1:8000",
        "air_gapped": True,
        "external_calls": False,
        "db_backend": DB_BACKEND,
        "local_ollama_enabled": os.getenv("USE_LOCAL_OLLAMA", "0") == "1",
        "inactivity_lock_minutes": INACTIVITY_LOCK_MINUTES,
    }


@app.post("/api/auth/login")
def login(payload: LoginRequest, request: Request, db: Session = Depends(get_db)) -> dict[str, Any]:
    user = db.query(User).filter(User.username == payload.username.strip(), User.is_active.is_(True)).first()
    if not user or not verify_password(payload.password, user.password_hash):
        log_audit(
            db,
            actor_username=payload.username.strip() or "unknown",
            actor_role="UNKNOWN",
            action="LOGIN_FAILED",
            status="DENIED_401",
            ip_address=request.client.host if request.client else "127.0.0.1",
        )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid username or password.")

    user.is_locked = False
    user.last_active_at = datetime.now(timezone.utc)
    db.commit()
    token = create_access_token(user)
    log_audit(
        db,
        actor_username=user.username,
        actor_role=user.role,
        action="LOGIN_SUCCESS",
        target_ref=user.badge_id,
        ip_address=request.client.host if request.client else "127.0.0.1",
    )
    return {"access_token": token, "token_type": "bearer", "user": _serialize_user(user)}


@app.get("/api/auth/me")
def auth_me(user: User = Depends(get_current_user)) -> dict[str, Any]:
    return {"user": _serialize_user(user)}


@app.post("/api/auth/lock")
def lock_session(
    request: Request,
    user: User = Depends(get_current_user_allow_locked),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    user.is_locked = True
    db.commit()
    log_audit(
        db,
        actor_username=user.username,
        actor_role=user.role,
        action="APP_LOCKED",
        target_ref="Manual Lock",
        ip_address=request.client.host if request.client else "127.0.0.1",
    )
    return {"locked": True, "message": "AayvuDesk AI locked. Enter password to resume."}


@app.post("/api/auth/unlock")
def unlock_session(
    payload: UnlockRequest,
    request: Request,
    user: User = Depends(get_current_user_allow_locked),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if not verify_password(payload.password, user.password_hash):
        log_audit(
            db,
            actor_username=user.username,
            actor_role=user.role,
            action="APP_UNLOCK_FAILED",
            status="DENIED_401",
            ip_address=request.client.host if request.client else "127.0.0.1",
        )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Incorrect password.")
    user.is_locked = False
    user.last_active_at = datetime.now(timezone.utc)
    db.commit()
    log_audit(
        db,
        actor_username=user.username,
        actor_role=user.role,
        action="APP_UNLOCKED",
        ip_address=request.client.host if request.client else "127.0.0.1",
    )
    return {"locked": False, "user": _serialize_user(user)}


# ------------------------- Cases (IO Only) -------------------------

@app.get("/api/cases")
def list_cases(user: User = Depends(require_io), db: Session = Depends(get_db)) -> dict[str, Any]:
    cases = db.query(Case).order_by(Case.id.asc()).all()
    return {"cases": [_serialize_case(c, db) for c in cases]}


@app.post("/api/cases", status_code=201)
def create_case(
    payload: CreateCaseRequest,
    request: Request,
    user: User = Depends(require_io),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if db.query(Case).filter(Case.case_number == payload.case_number.strip()).first():
        raise HTTPException(status_code=409, detail="Case number already exists.")
    c = Case(
        case_number=payload.case_number.strip(),
        title=payload.title.strip(),
        fir_number=payload.fir_number.strip(),
        police_station=payload.police_station.strip(),
        district=payload.district.strip(),
        crime_type=payload.crime_type.strip(),
        amount_lost_inr=payload.amount_lost_inr,
        complainant_name=payload.complainant_name.strip(),
        summary=payload.summary.strip(),
        source_folder=payload.source_folder.strip(),
        created_by=user.username,
    )
    db.add(c)
    db.commit()
    db.refresh(c)
    log_audit(
        db,
        actor_username=user.username,
        actor_role=user.role,
        action="CASE_CREATED",
        case_id=c.id,
        target_ref=c.case_number,
        ip_address=request.client.host if request.client else "127.0.0.1",
    )
    return {"case": _serialize_case(c, db)}


# ------------------------- Read-Only Scan & Parsing (IO Only) -------------------------

@app.post("/api/cases/{case_id}/scan")
def scan_case_folder(
    case_id: int,
    payload: ScanFolderRequest,
    request: Request,
    user: User = Depends(require_io),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise HTTPException(status_code=404, detail="Case not found.")
    folder = (payload.folder_path or case.source_folder or "").strip()
    if not folder:
        raise HTTPException(status_code=400, detail="Provide a local folder path to scan.")
    try:
        result = scan_folder_readonly(db, case_id=case_id, folder_path=folder)
    except PermissionError as exc:
        log_audit(
            db,
            actor_username=user.username,
            actor_role=user.role,
            action="SCAN_PATH_BLOCKED",
            case_id=case_id,
            target_ref=folder,
            status="DENIED_403",
            details={"reason": str(exc)},
            ip_address=request.client.host if request.client else "127.0.0.1",
        )
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc))
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))

    if payload.folder_path and payload.folder_path.strip() != case.source_folder:
        case.source_folder = payload.folder_path.strip()
        db.commit()

    log_audit(
        db,
        actor_username=user.username,
        actor_role=user.role,
        action="FOLDER_SCANNED_READONLY",
        case_id=case_id,
        target_ref=result["folder_path"],
        details={"total_supported": result["total_supported"], "skipped": result["skipped_count"]},
        ip_address=request.client.host if request.client else "127.0.0.1",
    )
    return result


@app.get("/api/cases/{case_id}/evidence")
def list_case_evidence(
    case_id: int,
    user: User = Depends(require_io),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    files = db.query(EvidenceFile).filter(EvidenceFile.case_id == case_id).order_by(EvidenceFile.id.asc()).all()
    return {"evidence": [_serialize_evidence(f) for f in files]}


@app.post("/api/evidence/{evidence_id}/approve-parse")
def approve_and_parse(
    evidence_id: int,
    payload: ApproveParseRequest,
    request: Request,
    user: User = Depends(require_io),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if not payload.confirmed_by_io:
        raise HTTPException(
            status_code=400,
            detail="Human-in-the-Loop violation: Officer must explicitly confirm (confirmed_by_io=true) before parsing.",
        )
    ev = db.query(EvidenceFile).filter(EvidenceFile.id == evidence_id).first()
    if not ev:
        raise HTTPException(status_code=404, detail="Evidence file not found.")
    if ev.file_ext == ".pdf":
        raise HTTPException(status_code=400, detail="Use 'Run Local OCR' endpoint for PDF CAF files.")

    if payload.file_type_override:
        ev.file_type = payload.file_type_override.upper().strip()
        db.commit()

    try:
        res = parse_evidence_file(
            db,
            ev,
            approved_by=user.username,
            custom_mapping=payload.custom_mapping,
            default_account_number=payload.default_account_number,
        )
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    log_audit(
        db,
        actor_username=user.username,
        actor_role=user.role,
        action="EVIDENCE_APPROVED_PARSED",
        case_id=ev.case_id,
        target_ref=ev.source_file,
        details={
            "sha256": ev.sha256,
            "file_type": ev.file_type,
            "ingested_rows": res["ingested_rows"],
            "rejected_rows": res["rejected_rows_count"],
            "fingerprint_reused": res["fingerprint_reused"],
        },
        ip_address=request.client.host if request.client else "127.0.0.1",
    )
    return res


@app.post("/api/evidence/{evidence_id}/run-ocr")
def trigger_local_ocr(
    evidence_id: int,
    request: Request,
    user: User = Depends(require_io),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    ev = db.query(EvidenceFile).filter(EvidenceFile.id == evidence_id).first()
    if not ev:
        raise HTTPException(status_code=404, detail="Evidence file not found.")
    if ev.file_ext != ".pdf":
        raise HTTPException(status_code=400, detail="Local OCR is supported only for PDF CAF files.")
    try:
        res = run_local_ocr_on_pdf(db, ev)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    log_audit(
        db,
        actor_username=user.username,
        actor_role=user.role,
        action="LOCAL_OCR_EXECUTED",
        case_id=ev.case_id,
        target_ref=ev.source_file,
        details={
            "sha256": ev.sha256,
            "overall_confidence": res["overall_confidence"],
            "low_confidence_flag_count": len(res["low_confidence_flags"]),
            "engine": res["engine"],
        },
        ip_address=request.client.host if request.client else "127.0.0.1",
    )
    return res


@app.post("/api/evidence/{evidence_id}/approve-ocr")
def approve_ocr(
    evidence_id: int,
    payload: ApproveOCRRequest,
    request: Request,
    user: User = Depends(require_io),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if not payload.confirmed_by_io:
        raise HTTPException(status_code=400, detail="Officer must explicitly confirm OCR fields before ingestion.")
    ev = db.query(EvidenceFile).filter(EvidenceFile.id == evidence_id).first()
    if not ev:
        raise HTTPException(status_code=404, detail="Evidence file not found.")

    res = approve_and_ingest_ocr_caf(db, ev, payload.fields, approved_by=user.username)
    log_audit(
        db,
        actor_username=user.username,
        actor_role=user.role,
        action="OCR_CAF_INGESTED",
        case_id=ev.case_id,
        target_ref=ev.source_file,
        details={"sha256": ev.sha256, "phone_number": res["phone_number"]},
        ip_address=request.client.host if request.client else "127.0.0.1",
    )
    return res


@app.get("/api/evidence/{evidence_id}/rejected-rows")
def get_rejected_rows(
    evidence_id: int,
    user: User = Depends(require_io),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    ev = db.query(EvidenceFile).filter(EvidenceFile.id == evidence_id).first()
    if not ev:
        raise HTTPException(status_code=404, detail="Evidence file not found.")
    return {
        "evidence_id": ev.id,
        "source_file": ev.source_file,
        "sha256": ev.sha256,
        "rejected_rows_count": ev.rejected_rows_count,
        "rejected_rows": json.loads(ev.rejected_rows_json or "[]"),
    }


@app.get("/api/fingerprints")
def list_fingerprints(
    user: User = Depends(require_io),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    fps = db.query(LayoutFingerprint).order_by(desc(LayoutFingerprint.hit_count)).all()
    return {
        "fingerprints": [
            {
                "id": fp.id,
                "header_signature": fp.header_signature,
                "file_type": fp.file_type,
                "provider_hint": fp.provider_hint,
                "raw_headers": json.loads(fp.raw_headers_json or "[]"),
                "column_mapping": json.loads(fp.column_mapping_json or "{}"),
                "hit_count": fp.hit_count,
                "updated_at": fp.updated_at.isoformat(),
            }
            for fp in fps
        ]
    }


# ------------------------- Evidence Inspector (IO Only) -------------------------

@app.get("/api/inspect/{table_name}/{record_id}")
def inspect_record(
    table_name: str,
    record_id: int,
    request: Request,
    user: User = Depends(require_io),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    model_map = {
        "cdr_records": CDRRecord,
        "ipdr_records": IPDRRecord,
        "caf_records": CAFRecord,
        "bank_transactions": BankTransaction,
    }
    model = model_map.get(table_name)
    if not model:
        raise HTTPException(status_code=400, detail="Invalid evidence table.")
    row = db.query(model).filter(model.id == record_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Record not found.")

    ev = db.query(EvidenceFile).filter(EvidenceFile.id == row.evidence_file_id).first()
    case = db.query(Case).filter(Case.id == row.case_id).first()

    # Fetch neighboring rows from same file for context highlight
    neighbors = (
        db.query(model)
        .filter(
            model.evidence_file_id == row.evidence_file_id,
            model.row_number >= max(1, row.row_number - 2),
            model.row_number <= row.row_number + 2,
        )
        .order_by(model.row_number.asc())
        .all()
    )

    def _row_dict(obj: Any) -> dict[str, Any]:
        return {
            "id": obj.id,
            "row_number": obj.row_number,
            "is_cited": obj.id == row.id,
            "raw": json.loads(obj.raw_json or "{}"),
        }

    log_audit(
        db,
        actor_username=user.username,
        actor_role=user.role,
        action="CITATION_INSPECTED",
        case_id=row.case_id,
        target_ref=f"{row.source_file}#row={row.row_number}",
        details={"table": table_name, "record_id": record_id, "sha256": row.sha256},
        ip_address=request.client.host if request.client else "127.0.0.1",
    )

    return {
        "table": table_name,
        "record_id": row.id,
        "case_id": row.case_id,
        "case_number": case.case_number if case else str(row.case_id),
        "case_title": case.title if case else "",
        "source_file": row.source_file,
        "file_path": ev.file_path if ev else "",
        "file_type": ev.file_type if ev else "",
        "row_number": row.row_number,
        "sha256": row.sha256,
        "raw_fields": json.loads(row.raw_json or "{}"),
        "context_rows": [_row_dict(n) for n in neighbors],
        "rejected_rows_count": ev.rejected_rows_count if ev else 0,
        "evidence_id": row.evidence_file_id,
    }


# ------------------------- Case-Isolated Chat (IO Only) -------------------------

@app.get("/api/cases/{case_id}/chat")
def get_case_chat(
    case_id: int,
    user: User = Depends(require_io),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    msgs = (
        db.query(ChatMessage)
        .filter(ChatMessage.case_id == case_id)
        .order_by(ChatMessage.id.asc())
        .all()
    )
    return {
        "case_id": case_id,
        "isolation_verified": True,
        "messages": [
            {
                "id": m.id,
                "case_id": m.case_id,
                "role": m.role,
                "content": m.content,
                "language": m.language,
                "intent": m.intent,
                "tool_used": m.tool_used,
                "is_advisory": m.is_advisory,
                "citations": json.loads(m.citations_json or "[]"),
                "findings": json.loads(m.findings_json or "{}"),
                "created_at": m.created_at.isoformat(),
            }
            for m in msgs
        ],
    }


@app.post("/api/cases/{case_id}/chat")
def send_case_chat(
    case_id: int,
    payload: ChatRequest,
    request: Request,
    user: User = Depends(require_io),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise HTTPException(status_code=404, detail="Case not found.")

    lang = payload.language if payload.language in {"en", "ta"} else "en"
    user_msg = ChatMessage(
        case_id=case_id,
        role="user",
        content=payload.message.strip(),
        language=lang,
        created_by=user.username,
    )
    db.add(user_msg)
    db.commit()
    db.refresh(user_msg)

    res = route_and_execute(db, case_id=case_id, raw_query=payload.message.strip(), ui_language=lang)

    asst_msg = ChatMessage(
        case_id=case_id,
        role="assistant",
        content=res["response_text"],
        language=res["language"],
        intent=res["intent"],
        tool_used=res["tool_used"],
        is_advisory=res["is_advisory"],
        citations_json=json.dumps(res["citations"], ensure_ascii=False, default=str),
        findings_json=json.dumps(res["findings"], ensure_ascii=False, default=str),
        created_by="aayvudesk-agent",
    )
    db.add(asst_msg)
    db.commit()
    db.refresh(asst_msg)

    log_audit(
        db,
        actor_username=user.username,
        actor_role=user.role,
        action="CASE_CHAT_QUERY",
        case_id=case_id,
        target_ref=res["tool_used"],
        details={
            "intent": res["intent"],
            "citation_count": len(res["citations"]),
            "glossary_hits": res["matched_glossary_terms"],
            "is_advisory": res["is_advisory"],
        },
        ip_address=request.client.host if request.client else "127.0.0.1",
    )

    return {
        "user_message_id": user_msg.id,
        "assistant_message": {
            "id": asst_msg.id,
            "case_id": case_id,
            "role": "assistant",
            "content": asst_msg.content,
            "language": asst_msg.language,
            "intent": asst_msg.intent,
            "tool_used": asst_msg.tool_used,
            "is_advisory": asst_msg.is_advisory,
            "normalized_query": res["normalized_query"],
            "matched_glossary_terms": res["matched_glossary_terms"],
            "engine": res["engine"],
            "citations": res["citations"],
            "findings": res["findings"],
            "created_at": asst_msg.created_at.isoformat(),
        },
    }


@app.delete("/api/cases/{case_id}/chat")
def clear_case_chat(
    case_id: int,
    request: Request,
    user: User = Depends(require_io),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    deleted = db.query(ChatMessage).filter(ChatMessage.case_id == case_id).delete()
    db.commit()
    log_audit(
        db,
        actor_username=user.username,
        actor_role=user.role,
        action="CASE_CHAT_CLEARED",
        case_id=case_id,
        details={"deleted_messages": deleted},
        ip_address=request.client.host if request.client else "127.0.0.1",
    )
    return {"cleared": True, "case_id": case_id, "deleted_messages": deleted}


# ------------------------- Section 94 BNSS Notices (IO Only) -------------------------

@app.post("/api/cases/{case_id}/notices")
def generate_notice(
    case_id: int,
    payload: NoticeRequest,
    request: Request,
    user: User = Depends(require_io),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise HTTPException(status_code=404, detail="Case not found.")
    try:
        res = compile_section_94_notice(
            db,
            case=case,
            notice_type=payload.notice_type,
            recipient_entity=payload.recipient_entity,
            recipient_email=payload.recipient_email,
            officer_name=payload.officer_name,
            officer_rank=payload.officer_rank,
            officer_phone=payload.officer_phone,
            officer_email=payload.officer_email,
            target_identifiers=payload.target_identifiers,
            date_range=payload.date_range,
            created_by=user.username,
        )
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    log_audit(
        db,
        actor_username=user.username,
        actor_role=user.role,
        action="NOTICE_DRAFT_GENERATED",
        case_id=case_id,
        target_ref=res["docx_filename"],
        details={
            "ref_no": res["ref_no"],
            "docx_sha256": res["docx_sha256"],
            "version": res["version"],
            "missing_fields_count": len(res["missing_fields"]),
            "auto_sent": False,
        },
        ip_address=request.client.host if request.client else "127.0.0.1",
    )
    return res


@app.get("/api/cases/{case_id}/notices")
def list_case_notices(
    case_id: int,
    user: User = Depends(require_io),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    notices = (
        db.query(GeneratedNotice)
        .filter(GeneratedNotice.case_id == case_id)
        .order_by(desc(GeneratedNotice.id))
        .all()
    )
    return {
        "notices": [
            {
                "id": n.id,
                "case_id": n.case_id,
                "version": n.version,
                "notice_type": n.notice_type,
                "recipient_entity": n.recipient_entity,
                "recipient_email": n.recipient_email,
                "docx_filename": n.docx_filename,
                "docx_sha256": n.docx_sha256,
                "download_url": f"/api/notices/{n.id}/download",
                "email_draft_text": n.email_draft_text,
                "missing_fields": json.loads(n.missing_fields_json or "[]"),
                "created_at": n.created_at.isoformat(),
            }
            for n in notices
        ]
    }


@app.get("/api/notices/{notice_id}/download")
def download_notice(
    notice_id: int,
    user: User = Depends(require_io),
    db: Session = Depends(get_db),
) -> FileResponse:
    n = db.query(GeneratedNotice).filter(GeneratedNotice.id == notice_id).first()
    if not n or not Path(n.docx_path).exists():
        raise HTTPException(status_code=404, detail="Notice file not found.")
    return FileResponse(
        path=n.docx_path,
        filename=n.docx_filename,
        media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    )


# ------------------------- Admin-Only Console -------------------------

@app.get("/api/admin/system-status")
def admin_system_status(
    user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    chain = verify_audit_chain(db)
    return {
        "admin_user": _serialize_user(user),
        "air_gapped": True,
        "bind_address": "127.0.0.1:8000",
        "db_backend": DB_BACKEND,
        "local_ollama_enabled": os.getenv("USE_LOCAL_OLLAMA", "0") == "1",
        "rbac_policy": "Admin accounts are strictly blocked (HTTP 403) from case chat, parsing, raw PII inspection, and notice generation.",
        "audit_chain": chain,
        "aggregate_counts": {
            "cases": db.query(Case).count(),
            "evidence_files": db.query(EvidenceFile).count(),
            "cdr_records": db.query(CDRRecord).count(),
            "ipdr_records": db.query(IPDRRecord).count(),
            "caf_records": db.query(CAFRecord).count(),
            "bank_transactions": db.query(BankTransaction).count(),
            "layout_fingerprints": db.query(LayoutFingerprint).count(),
            "notices_generated": db.query(GeneratedNotice).count(),
            "audit_entries": chain["total_entries"],
        },
    }


@app.get("/api/admin/audit-logs")
def admin_audit_logs(
    limit: int = Query(default=100, ge=1, le=500),
    user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    rows = db.query(AuditLog).order_by(desc(AuditLog.id)).limit(limit).all()
    chain = verify_audit_chain(db)
    return {
        "chain_integrity": chain,
        "logs": [
            {
                "id": r.id,
                "timestamp": r.timestamp.isoformat(),
                "actor_username": r.actor_username,
                "actor_role": r.actor_role,
                "action": r.action,
                "case_id": r.case_id,
                "target_ref": r.target_ref,
                "status": r.status,
                "details": json.loads(r.details_json or "{}"),
                "ip_address": r.ip_address,
                "prev_hash": r.prev_hash[:12],
                "entry_hash": r.entry_hash[:12],
            }
            for r in rows
        ],
    }


@app.get("/api/admin/audit-logs/verify")
def admin_verify_chain(
    user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return verify_audit_chain(db)


@app.get("/api/admin/audit-logs/export")
def admin_export_audit_csv(
    request: Request,
    user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> StreamingResponse:
    rows = db.query(AuditLog).order_by(AuditLog.id.asc()).all()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        ["id", "timestamp", "actor_username", "actor_role", "action", "case_id", "target_ref", "status", "details_json", "ip_address", "prev_hash", "entry_hash"]
    )
    for r in rows:
        writer.writerow(
            [r.id, r.timestamp.isoformat(), r.actor_username, r.actor_role, r.action, r.case_id or "", r.target_ref, r.status, r.details_json, r.ip_address, r.prev_hash, r.entry_hash]
        )
    buf.seek(0)
    log_audit(
        db,
        actor_username=user.username,
        actor_role=user.role,
        action="AUDIT_CSV_EXPORTED",
        details={"exported_rows": len(rows)},
        ip_address=request.client.host if request.client else "127.0.0.1",
    )
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="aayvudesk_audit_logs.csv"'},
    )


@app.get("/api/admin/pii-preview")
def admin_pii_preview(
    request: Request,
    user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    preview = generate_anonymized_preview(db, limit_per_table=8)
    log_audit(
        db,
        actor_username=user.username,
        actor_role=user.role,
        action="PII_ANONYMIZED_PREVIEW",
        details=preview["counts"],
        ip_address=request.client.host if request.client else "127.0.0.1",
    )
    return preview


# ------------------------- Offline Static Frontend -------------------------

if FRONTEND_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")


@app.get("/")
def serve_index() -> FileResponse:
    index_path = FRONTEND_DIR / "index.html"
    if not index_path.exists():
        raise HTTPException(status_code=404, detail="Frontend index.html not found.")
    return FileResponse(str(index_path))


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("app.main:app", host="127.0.0.1", port=8000, reload=False)
