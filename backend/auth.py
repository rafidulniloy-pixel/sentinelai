# auth.py
# Password scrambling (hashing) + login tokens (JWT) + a "who is logged in" check.

from datetime import datetime, timedelta, timezone
from pathlib import Path
import os
import secrets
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
def create_access_token(user_id: int) -> str:
    """Make a signed token that proves who the user is, valid for 60 minutes."""
    expire = datetime.now(timezone.utc) + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    payload = {"sub": str(user_id), "exp": expire}
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)


# --- "Who is logged in?" check for protected routes ---
bearer_scheme = HTTPBearer()


def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> models.User:
    """Read the token, confirm it's valid, and return the matching user."""
    token = credentials.credentials
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        user_id = int(payload.get("sub"))
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
        )

    user = db.query(models.User).filter(models.User.id == user_id).first()
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found",
        )
    return user