"""Database configuration with PostgreSQL primary and zero-config SQLite fallback."""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Generator

from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

logger = logging.getLogger("aayvudesk.database")

BACKEND_DIR = Path(__file__).resolve().parent.parent
SQLITE_PATH = BACKEND_DIR / "aayvudesk.db"
DEFAULT_SQLITE_URL = f"sqlite:///{SQLITE_PATH.as_posix()}"


class Base(DeclarativeBase):
    """Declarative base for all SQLAlchemy ORM models."""


def _build_engine() -> tuple[Engine, str]:
    configured_url = os.getenv("DATABASE_URL", "").strip()
    if configured_url:
        try:
            connect_args = {"check_same_thread": False} if configured_url.startswith("sqlite") else {}
            eng = create_engine(
                configured_url,
                connect_args=connect_args,
                pool_pre_ping=True,
                future=True,
            )
            with eng.connect() as conn:
                conn.exec_driver_sql("SELECT 1")
            db_kind = "postgresql" if configured_url.startswith("postgres") else "sqlite"
            logger.info("Connected to configured %s database.", db_kind)
            return eng, db_kind
        except Exception as exc:
            logger.warning(
                "Configured DATABASE_URL unreachable (%s). Falling back to local SQLite at %s.",
                exc,
                SQLITE_PATH,
            )

    eng = create_engine(
        DEFAULT_SQLITE_URL,
        connect_args={"check_same_thread": False},
        future=True,
    )

    @event.listens_for(eng, "connect")
    def _set_sqlite_pragmas(dbapi_connection, _connection_record):  # type: ignore[no-untyped-def]
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON;")
        cursor.execute("PRAGMA journal_mode=WAL;")
        cursor.close()

    logger.info("Using zero-config local SQLite database: %s", SQLITE_PATH)
    return eng, "sqlite"


engine, DB_BACKEND = _build_engine()
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine, future=True)


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency providing a scoped SQLAlchemy session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def ensure_audit_immutability_triggers(target_engine: Engine | None = None) -> None:
    """Install database-level append-only triggers on audit_logs (SQLite & PostgreSQL)."""
    eng = target_engine or engine
    dialect = eng.dialect.name
    with eng.begin() as conn:
        if dialect == "sqlite":
            conn.exec_driver_sql(
                """
                CREATE TRIGGER IF NOT EXISTS trg_audit_logs_no_update
                BEFORE UPDATE ON audit_logs
                BEGIN
                    SELECT RAISE(ABORT, 'audit_logs is strictly append-only: UPDATE is forbidden');
                END;
                """
            )
            conn.exec_driver_sql(
                """
                CREATE TRIGGER IF NOT EXISTS trg_audit_logs_no_delete
                BEFORE DELETE ON audit_logs
                BEGIN
                    SELECT RAISE(ABORT, 'audit_logs is strictly append-only: DELETE is forbidden');
                END;
                """
            )
        elif dialect == "postgresql":
            conn.exec_driver_sql(
                """
                CREATE OR REPLACE FUNCTION prevent_audit_logs_mutation()
                RETURNS trigger AS $$
                BEGIN
                    RAISE EXCEPTION 'audit_logs is strictly append-only: % is forbidden', TG_OP;
                END;
                $$ LANGUAGE plpgsql;
                """
            )
            conn.exec_driver_sql(
                """
                DO $$
                BEGIN
                    IF NOT EXISTS (
                        SELECT 1 FROM pg_trigger WHERE tgname = 'trg_audit_logs_no_update'
                    ) THEN
                        CREATE TRIGGER trg_audit_logs_no_update
                        BEFORE UPDATE ON audit_logs
                        FOR EACH ROW EXECUTE FUNCTION prevent_audit_logs_mutation();
                    END IF;
                    IF NOT EXISTS (
                        SELECT 1 FROM pg_trigger WHERE tgname = 'trg_audit_logs_no_delete'
                    ) THEN
                        CREATE TRIGGER trg_audit_logs_no_delete
                        BEFORE DELETE ON audit_logs
                        FOR EACH ROW EXECUTE FUNCTION prevent_audit_logs_mutation();
                    END IF;
                END $$;
                """
            )


def init_db() -> None:
    """Create all tables if they do not exist and enforce DB-level audit immutability triggers."""
    from . import models  # noqa: F401

    Base.metadata.create_all(bind=engine)
    ensure_audit_immutability_triggers(engine)
