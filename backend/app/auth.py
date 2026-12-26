"""Offline authentication, bcrypt hashing, JWT tokens, 30-min inactivity lock, and strict RBAC."""

from __future__ import annotations

import os
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

import bcrypt
import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from .audit import log_audit
from .database import get_db
from .models import User

# Cryptographic signing secret; read from env or generate ephemeral CSPRNG secret per process
JWT_SECRET = os.getenv("AAYVUDESK_JWT_SECRET") or secrets.token_hex(32)
JWT_ALGORITHM = "HS256"
TOKEN_EXPIRE_HOURS = 8
INACTIVITY_LOCK_MINUTES = 30

security_scheme = HTTPBearer(auto_error=False)


def hash_password(plain: str) -> str:
    return bcrypt.hashpw(plain.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def verify_password(plain: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(plain.encode("utf-8"), hashed.encode("utf-8"))
    except Exception:
        return False


def create_access_token(user: User) -> str:
    now = datetime.now(timezone.utc)
    payload: dict[str, Any] = {
        "sub": user.username,
        "uid": user.id,
        "role": user.role,
        "name": user.full_name,
        "badge": user.badge_id,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(hours=TOKEN_EXPIRE_HOURS)).timestamp()),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def seed_default_users(db: Session) -> None:
    """Seed one IO user and one Admin user when initializing a fresh database.
    Reads passwords strictly from env (AAYVUDESK_IO_PASS / AAYVUDESK_ADMIN_PASS).
    If unset on a fresh DB, generates strong ephemeral random passwords and prints them once locally.
    """
    defaults = [
        {
            "username": "io_chennai",
            "full_name": "Insp. Karthikeyan R.",
            "badge_id": "TN-CCW-IO-0412",
            "station": "Chennai Central Cyber Crime PS",
            "role": "IO",
            "env_var": "AAYVUDESK_IO_PASS",
        },
        {
            "username": "admin_wing",
            "full_name": "DSP Meenakshi S. (Admin)",
            "badge_id": "TN-CCW-ADM-0008",
            "station": "TN Police Cyber Crime Wing HQ",
            "role": "ADMIN",
            "env_var": "AAYVUDESK_ADMIN_PASS",
        },
    ]
    for item in defaults:
        existing = db.query(User).filter(User.username == item["username"]).first()
        if not existing:
            env_pass = os.getenv(item["env_var"], "").strip()
            plain_pass = env_pass if env_pass else secrets.token_urlsafe(14)
            if not env_pass:
                print(
                    f"[BOOTSTRAP] Generated one-time initial password for '{item['username']}' "
                    f"(set {item['env_var']} in .env to control it): {plain_pass}"
                )
            user = User(
                username=item["username"],
                full_name=item["full_name"],
                badge_id=item["badge_id"],
                station=item["station"],
                role=item["role"],
                password_hash=hash_password(plain_pass),
                is_active=True,
                is_locked=False,
                last_active_at=datetime.now(timezone.utc),
            )
            db.add(user)
            db.commit()


def _check_and_update_activity(user: User, db: Session, allow_locked: bool = False) -> None:
    now = datetime.now(timezone.utc)
    last = user.last_active_at
    if last is not None:
        if last.tzinfo is None:
            last = last.replace(tzinfo=timezone.utc)
        idle_seconds = (now - last).total_seconds()
        if idle_seconds > INACTIVITY_LOCK_MINUTES * 60:
            user.is_locked = True
            db.commit()
    if user.is_locked and not allow_locked:
        raise HTTPException(
            status_code=status.HTTP_423_LOCKED,
            detail="Session locked due to inactivity (30-minute policy) or manual lock. Unlock with password.",
        )
    if not allow_locked:
        user.last_active_at = now
        db.commit()


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(security_scheme),
    db: Session = Depends(get_db),
) -> User:
    if not credentials or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication token required.",
        )
    try:
        payload = jwt.decode(credentials.credentials, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session token expired.")
    except jwt.PyJWTError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid authentication token.")

    username = payload.get("sub")
    user = db.query(User).filter(User.username == username, User.is_active.is_(True)).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found or inactive.")

    _check_and_update_activity(user, db, allow_locked=False)
    return user


def get_current_user_allow_locked(
    credentials: HTTPAuthorizationCredentials | None = Depends(security_scheme),
    db: Session = Depends(get_db),
) -> User:
    if not credentials or credentials.scheme.lower() != "bearer":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication token required.")
    try:
        payload = jwt.decode(credentials.credentials, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except jwt.PyJWTError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid authentication token.")
    username = payload.get("sub")
    user = db.query(User).filter(User.username == username, User.is_active.is_(True)).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found or inactive.")
    return user


def require_io(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> User:
    """Strictly restrict operational forensic endpoints to Investigating Officers (IO).
    Admins are ALWAYS blocked with HTTP 403 Forbidden.
    """
    if user.role != "IO":
        log_audit(
            db,
            actor_username=user.username,
            actor_role=user.role,
            action="RBAC_BLOCKED",
            target_ref=f"{request.method} {request.url.path}",
            status="DENIED_403",
            details={"reason": "Admin role forbidden from IO forensic operations"},
            ip_address=request.client.host if request.client else "127.0.0.1",
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="403 Forbidden: Investigating Officer (IO) role required. Admin accounts are strictly blocked from case chat, evidence parsing, raw PII inspection, and notice generation.",
        )
    return user


def require_admin(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> User:
    """Strictly restrict audit log exports and PII anonymization previews to Admin role."""
    if user.role != "ADMIN":
        log_audit(
            db,
            actor_username=user.username,
            actor_role=user.role,
            action="RBAC_BLOCKED",
            target_ref=f"{request.method} {request.url.path}",
            status="DENIED_403",
            details={"reason": "IO role forbidden from Admin-only endpoint"},
            ip_address=request.client.host if request.client else "127.0.0.1",
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="403 Forbidden: Admin role required.",
        )
    return user
