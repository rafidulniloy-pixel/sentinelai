# auth.py
# Password scrambling (hashing) + login tokens (JWT) + a "who is logged in" check.

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional, Tuple
import logging
import os
import secrets
import threading
import time
import warnings
import bcrypt
import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy.orm import Session

import models
from database import get_db

# --- Settings ---
# SECRET_KEY signs every login token. Anyone who knows it can forge a token
# for any user, so it must be long, random and never written in the code.
#
# 1. Read the project's .env file (sentinelai/.env) when running locally.
#    override=False: a real environment variable (e.g. set by Docker Compose)
#    always wins over the file.
try:
    from dotenv import load_dotenv
    load_dotenv(Path(__file__).resolve().parent.parent / ".env", override=False)
except ImportError:
    pass  # python-dotenv not installed: rely on real environment variables

# 2. Never fall back to a key that is written in the code (anyone on GitHub
#    could read it). If no usable key is set, make a random one for this run.
#    Safe, but every restart logs everyone out -- so set SECRET_KEY in .env.
MIN_SECRET_LENGTH = 32
SECRET_KEY = (os.getenv("SECRET_KEY") or "").strip()
if len(SECRET_KEY) < MIN_SECRET_LENGTH:
    warnings.warn(
        "SECRET_KEY is missing or shorter than %d characters. Using a random "
        "temporary key: all users will be logged out when the server restarts. "
        "Put a long random SECRET_KEY in sentinelai/.env." % MIN_SECRET_LENGTH,
        RuntimeWarning,
    )
    SECRET_KEY = secrets.token_urlsafe(64)
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "60"))


# --- Password hashing ---
def hash_password(password: str) -> str:
    """Scramble a plain password into safe, unreadable text."""
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def verify_password(password: str, password_hash: str) -> bool:
    """Check a typed password against the scrambled version in the database.

    Returns False (never crashes) for passwords bcrypt cannot handle, such as
    anything longer than 72 bytes.
    """
    try:
        return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))
    except ValueError:
        return False


# A real bcrypt hash of a random password nobody knows. When a login names an
# email that does not exist, we still check the password against this hash, so
# a wrong email takes as long as a wrong password. Otherwise the response time
# alone reveals which emails have accounts (measured: 283 ms vs 4 ms).
DUMMY_PASSWORD_HASH = bcrypt.hashpw(secrets.token_bytes(16), bcrypt.gensalt()).decode("utf-8")


# --- Login token (JWT) ---
def create_access_token(user_id: int, session_version: int = 0) -> str:
    """Make a signed token that proves who the user is, valid for 60 minutes.

    "ver" is the user's session_version when the token was made. When an
    admin resets the password or disables the account, the number in the
    database goes up and every older token stops working (user_from_token).
    """
    expire = datetime.now(timezone.utc) + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    payload = {"sub": str(user_id), "exp": expire, "ver": int(session_version or 0)}
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)


def check_token(db: Session, token: str) -> Tuple[Optional[models.User], str]:
    """Return (user, "") for a usable token, or (None, reason) if it is not.

    One place for every token check, used by normal requests (get_current_user)
    and by the live WebSocket (live.py). A token is usable only if:
      * the signature is ours and it has not expired,
      * the account still exists and is not disabled,
      * it was made after the last password reset / disable (session_version).
    The role is NOT stored in the token: it is read from the database on every
    request, so a role change takes effect immediately.
    """
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        user_id = int(payload.get("sub"))
        token_version = int(payload.get("ver", 0))
    except Exception:
        return None, "Invalid or expired token"

    user = db.query(models.User).filter(models.User.id == user_id).first()
    if user is None:
        return None, "User not found"
    if not user.is_active:
        return None, "This account has been disabled. Ask your SentinelAI administrator."
    if token_version != int(user.session_version or 0):
        return None, "Your session has ended. Please sign in again."
    return user, ""


# --- "Who is logged in?" check for protected routes ---
bearer_scheme = HTTPBearer()


def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> models.User:
    """Read the token, confirm it's valid, and return the matching user."""
    user, reason = check_token(db, credentials.credentials)
    if user is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=reason)
    return user


# --- "Is this user an administrator?" check for the Admin page -------------
# OWASP: access control must be enforced on the SERVER, on every request, and
# deny by default. Hiding the Admin button in the browser is only cosmetic;
# this check is what actually protects /admin/... .
log = logging.getLogger("sentinelai.auth")

_DENIED_LOG_EVERY = 60          # seconds: at most one audit row per user per minute
_last_denied: dict = {}
_denied_lock = threading.Lock()


def _should_record_denial(user_id: int) -> bool:
    now = time.monotonic()
    with _denied_lock:
        last = _last_denied.get(user_id)
        if last is not None and now - last < _DENIED_LOG_EVERY:
            return False
        if len(_last_denied) > 10_000:      # memory cap
            _last_denied.clear()
        _last_denied[user_id] = now
        return True


def require_admin(
    user: models.User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> models.User:
    """Allow the request only for an active administrator; otherwise 403."""
    if user.role == models.ROLE_ADMIN:
        return user
    log.warning("Refused admin access for %s (role=%s)", user.email, user.role)
    if _should_record_denial(user.id):
        try:
            db.add(models.AuditEvent(
                actor_email=user.email,
                action="admin_access_denied",
                detail="A non-admin account tried to use the Admin page.",
            ))
            db.commit()
        except Exception:
            db.rollback()   # never let logging failure change the answer
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Administrator access required",
    )