"""Append-only tamper-evident audit logging with SHA-256 hash chaining."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import desc
from sqlalchemy.orm import Session

from .models import AuditLog


def _compute_entry_hash(
    prev_hash: str,
    ts_iso: str,
    actor_username: str,
    actor_role: str,
    action: str,
    case_id: int | None,
    target_ref: str,
    status: str,
    details_json: str,
) -> str:
    payload = "|".join(
        [
            prev_hash,
            ts_iso,
            actor_username,
            actor_role,
            action,
            str(case_id) if case_id is not None else "",
            target_ref,
            status,
            details_json,
        ]
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def log_audit(
    db: Session,
    *,
    actor_username: str,
    actor_role: str,
    action: str,
    case_id: int | None = None,
    target_ref: str = "",
    status: str = "SUCCESS",
    details: dict[str, Any] | None = None,
    ip_address: str = "127.0.0.1",
) -> AuditLog:
    """Append a hash-chained immutable audit entry."""
    last_entry = db.query(AuditLog).order_by(desc(AuditLog.id)).first()
    prev_hash = last_entry.entry_hash if last_entry else "GENESIS"
    now = datetime.now(timezone.utc)
    ts_iso = now.isoformat()
    details_json = json.dumps(details or {}, ensure_ascii=False, sort_keys=True)
    entry_hash = _compute_entry_hash(
        prev_hash=prev_hash,
        ts_iso=ts_iso,
        actor_username=actor_username,
        actor_role=actor_role,
        action=action,
        case_id=case_id,
        target_ref=target_ref,
        status=status,
        details_json=details_json,
    )
    row = AuditLog(
        timestamp=now,
        actor_username=actor_username,
        actor_role=actor_role,
        action=action,
        case_id=case_id,
        target_ref=target_ref,
        status=status,
        details_json=details_json,
        ip_address=ip_address,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def verify_audit_chain(db: Session) -> dict[str, Any]:
    """Verify integrity of the entire append-only SHA-256 audit chain."""
    rows = db.query(AuditLog).order_by(AuditLog.id.asc()).all()
    expected_prev = "GENESIS"
    broken_ids: list[int] = []
    for row in rows:
        ts = row.timestamp
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        computed = _compute_entry_hash(
            prev_hash=row.prev_hash,
            ts_iso=ts.isoformat(),
            actor_username=row.actor_username,
            actor_role=row.actor_role,
            action=row.action,
            case_id=row.case_id,
            target_ref=row.target_ref,
            status=row.status,
            details_json=row.details_json,
        )
        if row.prev_hash != expected_prev or row.entry_hash != computed:
            broken_ids.append(row.id)
        expected_prev = row.entry_hash
    return {
        "total_entries": len(rows),
        "chain_valid": len(broken_ids) == 0,
        "broken_ids": broken_ids,
        "latest_hash": expected_prev,
    }
