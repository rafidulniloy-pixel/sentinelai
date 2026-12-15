# migrations.py
# =============================================================================
# Small, safe database upgrades that run once when the server starts.
#
# Why this file exists:
#   Base.metadata.create_all() (in main.py) creates tables that are MISSING,
#   but it never adds new columns to a table that already exists. The Admin
#   panel added three columns to "users" (role, is_active, session_version).
#   Without this file, an old sentinelai.db or Postgres volume would crash
#   with "no such column: users.role" on the first login.
#
# What it does (every step is safe to run again and again):
#   1. Adds any of the three columns that are missing, with a default value,
#      so existing accounts keep working: role='analyst', is_active=true,
#      session_version=0. No data is deleted or changed.
#   2. Makes sure at least one ACTIVE administrator exists. If accounts exist
#      but none is an active admin (for example, right after this upgrade),
#      the OLDEST active account (lowest id = first one created) becomes the
#      administrator. This is written to the audit log.
#      If there are no accounts at all, nothing happens: the first person to
#      register becomes the administrator (main.py, /auth/register).
# =============================================================================

import logging

from sqlalchemy import inspect, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

import models

log = logging.getLogger("sentinelai.migrations")


def _column_sql(dialect: str) -> dict:
    """The ALTER TABLE text for each new column, for this database type.

    SQLite stores true/false as 1/0; PostgreSQL needs the words TRUE/FALSE.
    The column names and values here are fixed strings written by us, never
    user input, so building the SQL text is safe.
    """
    true_value = "1" if dialect == "sqlite" else "TRUE"
    return {
        "role": "ALTER TABLE users ADD COLUMN role VARCHAR NOT NULL DEFAULT 'analyst'",
        "is_active": f"ALTER TABLE users ADD COLUMN is_active BOOLEAN NOT NULL DEFAULT {true_value}",
        "session_version": "ALTER TABLE users ADD COLUMN session_version INTEGER NOT NULL DEFAULT 0",
    }


def _existing_columns(engine) -> set:
    return {c["name"] for c in inspect(engine).get_columns("users")}


def add_missing_user_columns(engine) -> list:
    """Add role / is_active / session_version to an old users table."""
    added = []
    for name, sql in _column_sql(engine.dialect.name).items():
        if name in _existing_columns(engine):
            continue
        try:
            with engine.begin() as conn:   # its own transaction per column
                conn.execute(text(sql))
            added.append(name)
            log.warning("Database upgrade: added column users.%s", name)
        except SQLAlchemyError:
            # A second server process may have added it a moment ago. That
            # is fine; anything else is a real problem and is raised.
            if name not in _existing_columns(engine):
                raise
    return added


def ensure_an_admin(engine):
    """If accounts exist but no active admin does, promote the oldest one.

    Returns the promoted email, or None if nothing had to change.
    """
    with Session(engine) as db:
        has_admin = (
            db.query(models.User.id)
            .filter(models.User.role == models.ROLE_ADMIN, models.User.is_active.is_(True))
            .first()
        )
        if has_admin:
            return None
        oldest = (
            db.query(models.User)
            .filter(models.User.is_active.is_(True))
            .order_by(models.User.id)
            .first()
        )
        if oldest is None:
            return None   # empty database: the first registration becomes admin
        oldest.role = models.ROLE_ADMIN
        db.add(models.AuditEvent(
            actor_email="system",
            action="promote_to_admin",
            target_email=oldest.email,
            detail="No active administrator existed, so the oldest active "
                   "account was made administrator automatically at startup.",
        ))
        db.commit()
        log.warning("No active administrator found: made %s the administrator", oldest.email)
        return oldest.email


def upgrade_schema(engine) -> None:
    """Run every step above. Called from main.py right after create_all()."""
    add_missing_user_columns(engine)
    ensure_an_admin(engine)
