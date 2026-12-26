"""Read-only folder scanner that computes SHA-256 hashes without modifying source files."""

from __future__ import annotations

import hashlib
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from ..models import EvidenceFile

SUPPORTED_EXTENSIONS = {".csv", ".xlsx", ".xls", ".pdf"}
CHUNK_SIZE = 1024 * 1024  # 1 MB streaming hash
DEFAULT_ALLOWED_ROOT = Path(__file__).resolve().parent.parent.parent.parent / "test_data" / "cases"


def get_allowed_evidence_roots(override_roots: list[str] | None = None) -> list[Path]:
    """Return resolved allow-listed root directories for read-only evidence scanning."""
    if override_roots is not None:
        raw_roots = override_roots
    else:
        env_val = os.getenv("AAYVUDESK_ALLOWED_EVIDENCE_ROOTS", "").strip()
        raw_roots = [r.strip() for r in env_val.split(os.pathsep) if r.strip()] if env_val else [str(DEFAULT_ALLOWED_ROOT)]
    resolved: list[Path] = []
    for r in raw_roots:
        resolved.append(Path(r).expanduser().resolve())
    return resolved


def _is_within_allowed_roots(path: Path, roots: list[Path]) -> bool:
    """Strictly verify resolved realpath is inside at least one approved root (blocks .. and symlinks)."""
    real = path.resolve()
    for root in roots:
        try:
            if real.is_relative_to(root):
                return True
        except ValueError:
            continue
    return False


def compute_sha256(file_path: Path) -> str:
    """Compute streaming SHA-256 hash in strict read-only binary mode."""
    digest = hashlib.sha256()
    with file_path.open("rb") as fh:
        while True:
            chunk = fh.read(CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def detect_file_type(filename: str) -> str:
    """Heuristic file-type classification prior to IO confirmation."""
    low = filename.lower()
    if "cdr" in low or "call_detail" in low or "calldetail" in low:
        return "CDR"
    if "ipdr" in low or "nat_log" in low or "ip_log" in low:
        return "IPDR"
    if "caf" in low or "kyc" in low or "subscriber" in low:
        return "CAF"
    if any(tok in low for tok in ("bank", "stmt", "statement", "txn", "transaction", "hdfc", "iob", "sbi", "axis", "icici")):
        return "BANK"
    if low.endswith(".pdf"):
        return "CAF"
    return "UNKNOWN"


def scan_folder_readonly(
    db: Session,
    case_id: int,
    folder_path: str,
    allowed_roots: list[str] | None = None,
) -> dict[str, Any]:
    """Scan a local directory in strict read-only mode and build an inventory for IO approval.

    Enforces allow-listed evidence roots (blocking directory traversal and symlink escapes).
    NEVER auto-ingests rows into forensic tables.
    NEVER modifies, renames, or deletes any source file.
    """
    roots = get_allowed_evidence_roots(allowed_roots)
    target = Path(folder_path).expanduser().resolve()
    if not _is_within_allowed_roots(target, roots):
        raise PermissionError(
            f"Access denied: folder '{target}' is outside approved evidence root(s): "
            f"{', '.join(str(r) for r in roots)}"
        )
    if not target.exists() or not target.is_dir():
        raise FileNotFoundError(f"Evidence folder not found or is not a directory: {folder_path}")

    discovered: list[dict[str, Any]] = []
    skipped_files: list[dict[str, str]] = []

    for entry in sorted(target.rglob("*")):
        # Block symlink/junction escapes pointing outside approved roots
        real_entry = entry.resolve()
        if not _is_within_allowed_roots(real_entry, roots):
            skipped_files.append({"file": entry.name, "reason": "Blocked: resolved path escapes approved evidence root (symlink/traversal)"})
            continue
        if not real_entry.is_file():
            continue
        entry = real_entry
        ext = entry.suffix.lower()
        if ext not in SUPPORTED_EXTENSIONS:
            skipped_files.append({"file": entry.name, "reason": f"Unsupported extension ({ext or 'none'})"})
            continue

        stat = entry.stat()
        mtime_iso = datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat()
        sha256 = compute_sha256(entry)
        file_type = detect_file_type(entry.name)
        abs_path = str(entry.resolve())

        existing = (
            db.query(EvidenceFile)
            .filter(
                EvidenceFile.case_id == case_id,
                EvidenceFile.file_path == abs_path,
            )
            .first()
        )
        tamper_alert = False
        if existing:
            if existing.sha256 != sha256:
                tamper_alert = True
            ev = existing
        else:
            ev = EvidenceFile(
                case_id=case_id,
                source_file=entry.name,
                file_path=abs_path,
                file_type=file_type,
                file_ext=ext,
                file_size_bytes=stat.st_size,
                file_mtime_utc=mtime_iso,
                sha256=sha256,
                status="SCANNED",
                total_rows=0,
                ingested_rows=0,
                rejected_rows_count=0,
            )
            db.add(ev)
            db.commit()
            db.refresh(ev)

        discovered.append(
            {
                "id": ev.id,
                "source_file": ev.source_file,
                "file_path": ev.file_path,
                "file_type": ev.file_type,
                "file_ext": ev.file_ext,
                "file_size_bytes": ev.file_size_bytes,
                "file_mtime_utc": ev.file_mtime_utc,
                "sha256": sha256,
                "status": ev.status,
                "tamper_alert": tamper_alert,
                "is_readonly_verified": True,
                "total_rows": ev.total_rows,
                "ingested_rows": ev.ingested_rows,
                "rejected_rows_count": ev.rejected_rows_count,
                "can_run_ocr": ext == ".pdf",
                "can_approve_parse": ext in {".csv", ".xlsx", ".xls"},
            }
        )

    return {
        "folder_path": str(target),
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "total_supported": len(discovered),
        "skipped_count": len(skipped_files),
        "skipped_files": skipped_files,
        "inventory": discovered,
        "note": "Read-only scan complete. Source files were NOT modified. Awaiting IO confirmation before parsing or OCR ingestion.",
    }
