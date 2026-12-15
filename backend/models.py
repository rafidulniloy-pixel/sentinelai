# models.py
# This file describes our database tables as Python classes.

from sqlalchemy import Column, Integer, String, DateTime, Boolean
from sqlalchemy.sql import func, true
from database import Base

# The two kinds of account. "admin" can manage other accounts on the Admin
# page; "analyst" can use everything else. Any other value is treated as
# NOT admin (deny by default).
ROLE_ADMIN = "admin"
ROLE_ANALYST = "analyst"
ROLES = (ROLE_ADMIN, ROLE_ANALYST)


# The "users" table (accounts that can log in to SentinelAI).
class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    full_name = Column(String, nullable=False)
    email = Column(String, unique=True, index=True, nullable=False)
    password_hash = Column(String, nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    # Added for the Admin panel. Old databases get these columns from
    # migrations.py when the server starts.
    role = Column(String, nullable=False, default=ROLE_ANALYST, server_default=ROLE_ANALYST)
    is_active = Column(Boolean, nullable=False, default=True, server_default=true())
    # Goes up by one when an admin resets the password or disables the
    # account. Every login token carries the number it was made with, so old
    # tokens stop working at once (auth.py, user_from_token).
    session_version = Column(Integer, nullable=False, default=0, server_default="0")


# Who did what on the Admin page (create account, change role, disable,
# reset password, and refused attempts to open it). Emails are stored as
# text, so the record stays readable even if an account changes later.
# Passwords are never written here.
class AuditEvent(Base):
    __tablename__ = "audit_events"

    id = Column(Integer, primary_key=True, index=True)
    at = Column(DateTime(timezone=True), server_default=func.now(), index=True)
    actor_email = Column(String, nullable=False)    # who did it ("system" for automatic steps)
    action = Column(String, nullable=False)         # e.g. "create_user", "disable_user"
    target_email = Column(String)                   # whose account it affected
    detail = Column(String)                         # short plain-English note


# The "log_entries" table — one row per line of an uploaded log file.
class LogEntry(Base):
    __tablename__ = "log_entries"

    id = Column(Integer, primary_key=True, index=True)
    event_time = Column(DateTime, index=True, nullable=False)   # when the event happened
    source_ip = Column(String, index=True, nullable=False)      # who did it (IP address)
    username = Column(String, index=True)                       # which account was targeted
    event_type = Column(String, index=True, nullable=False)     # login_failed / login_success / connection
    status = Column(String)                                     # extra status text (optional)
    port = Column(Integer)                                      # port touched (for port scans)
    country = Column(String)                                    # login country (for impossible travel)
    password_sig = Column(String)                               # password fingerprint (synthetic demo only)
    uploaded_at = Column(DateTime(timezone=True), server_default=func.now())


# The "alerts" table — one row per detected attack.
class Alert(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, index=True)
    attack_type = Column(String, index=True, nullable=False)    # e.g. "Brute Force Attack"
    source_ip = Column(String, index=True)                      # offending IP (if applicable)
    username = Column(String)                                   # affected account (if applicable)
    risk_level = Column(String, nullable=False)                 # Low / Medium / High
    risk_score = Column(Integer, nullable=False)                # 0-100
    evidence = Column(String)                                   # short human-readable proof
    recommendation = Column(String)                             # suggested action
    detected_at = Column(DateTime(timezone=True), server_default=func.now())