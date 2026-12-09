# schemas.py
# These describe the SHAPE of data going in and out of our API.

from datetime import datetime
from pydantic import BaseModel, EmailStr, Field, field_validator

# bcrypt only looks at the first 72 BYTES of a password, and the bcrypt library
# refuses anything longer (the server crashed with a 500 on a long Bangla
# password). Bangla letters take 3 bytes each, so 72 bytes is about 24 of them.
PASSWORD_MIN_CHARS = 8
PASSWORD_MAX_BYTES = 72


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
        if len(value.encode("utf-8")) > PASSWORD_MAX_BYTES:
            raise ValueError(
                "Password is too long: at most 72 bytes "
                "(about 72 English letters or 24 Bangla letters)"
            )
        return value


# Data we SEND BACK about a user (notice: no password!).
class UserOut(BaseModel):
    id: int
    full_name: str
    email: EmailStr
    created_at: datetime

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