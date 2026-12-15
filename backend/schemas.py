# schemas.py
# These describe the SHAPE of data going in and out of our API.

from datetime import datetime
from typing import Literal, Optional
from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

# bcrypt only looks at the first 72 BYTES of a password, and the bcrypt library
# refuses anything longer (the server crashed with a 500 on a long Bangla
# password). Bangla letters take 3 bytes each, so 72 bytes is about 24 of them.
PASSWORD_MIN_CHARS = 8
PASSWORD_MAX_BYTES = 72


def check_password_bytes(value: str) -> str:
    """Shared rule for every place a password is set (register, admin)."""
    if len(value.encode("utf-8")) > PASSWORD_MAX_BYTES:
        raise ValueError(
            "Password is too long: at most 72 bytes "
            "(about 72 English letters or 24 Bangla letters)"
        )
    return value


# Data we EXPECT when someone registers.
class UserCreate(BaseModel):
    full_name: str = Field(min_length=1, max_length=100)
    email: EmailStr
    password: str = Field(min_length=PASSWORD_MIN_CHARS, max_length=PASSWORD_MAX_BYTES)

    @field_validator("full_name")
    @classmethod
    def name_not_blank(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("Full name cannot be empty")
        return value

    @field_validator("password")
    @classmethod
    def password_fits_bcrypt(cls, value: str) -> str:
        return check_password_bytes(value)


# Data we SEND BACK about a user (notice: no password!).
class UserOut(BaseModel):
    id: int
    full_name: str
    email: EmailStr
    created_at: Optional[datetime] = None
    role: str = "analyst"
    is_active: bool = True

    class Config:
        from_attributes = True


# Data we EXPECT when someone logs in.
class LoginRequest(BaseModel):
    email: EmailStr
    # Upper bound only, so a huge body cannot tie up the server. The real
    # rules are checked at registration.
    password: str = Field(max_length=256)


# The login "wristband" (token) we send back after a successful login.
class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"

# --- Admin page -------------------------------------------------------------
# extra="forbid": any field we did not list (for example "is_admin": true or
# "session_version": 0) is rejected with 422 instead of being silently
# accepted. This blocks "mass assignment" tricks (OWASP API Security).
Role = Literal["admin", "analyst"]


# An admin creates an account for a colleague.
class AdminUserCreate(UserCreate):
    model_config = ConfigDict(extra="forbid")
    role: Role = "analyst"


# An admin changes a colleague's role or turns the account on/off.
class AdminUserUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: Optional[Role] = None
    is_active: Optional[bool] = None


# An admin sets a new password for a colleague who forgot theirs.
class AdminPasswordReset(BaseModel):
    model_config = ConfigDict(extra="forbid")
    new_password: str = Field(min_length=PASSWORD_MIN_CHARS, max_length=PASSWORD_MAX_BYTES)

    @field_validator("new_password")
    @classmethod
    def password_fits_bcrypt(cls, value: str) -> str:
        return check_password_bytes(value)


# One line of the admin activity record.
class AuditEventOut(BaseModel):
    id: int
    at: Optional[datetime] = None
    actor_email: str
    action: str
    target_email: Optional[str] = None
    detail: Optional[str] = None

    class Config:
        from_attributes = True
