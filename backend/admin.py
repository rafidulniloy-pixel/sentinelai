# admin.py
# =============================================================================
# The Admin panel's backend: manage who can use this SentinelAI installation.
#
# Every route under /admin needs a logged-in ADMINISTRATOR. The check is
# attached to the whole router (dependencies=[Depends(require_admin)]), so a
# new route added here later is protected automatically ("secure by default",
# OWASP: deny by default, enforce on the server, on every request).
#
#   GET   /admin/users                       list accounts
#   POST  /admin/users                       create an account for a colleague
#   PATCH /admin/users/{id}                  change role, or disable / enable
#   POST  /admin/users/{id}/reset-password   set a new password
#   GET   /admin/audit                       recent admin activity
#
#   GET   /auth/registration-status          PUBLIC: is self-registration open?
#
# Safety rules:
#   * Accounts are disabled, never deleted, so the activity record stays whole.
#   * An admin cannot disable or demote THEMSELVES, and the last active admin
#     can never be removed, so nobody can lock the installation out by mistake.
#   * Disabling an account or resetting its password ends all of that
#     person's open sessions at once (session_version, see auth.py).
#   * Every change is written to the audit_events table. Passwords never are.
# =============================================================================

from typing import List

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func
from sqlalchemy.orm import Session

import models
import schemas
from auth import hash_password, require_admin
from database import get_db

router = APIRouter(
    prefix="/admin",
    tags=["admin"],
    dependencies=[Depends(require_admin)],
)

# Routes that must work WITHOUT logging in (the register page needs to know
# whether to show the form).
public_router = APIRouter(tags=["auth"])


def _audit(db: Session, actor: models.User, action: str, target: models.User, detail: str) -> None:
    db.add(models.AuditEvent(
        actor_email=actor.email,
        action=action,
        target_email=target.email,
        detail=detail,
    ))


def _active_admin_count(db: Session) -> int:
    return (
        db.query(models.User)
        .filter(models.User.role == models.ROLE_ADMIN, models.User.is_active.is_(True))
        .count()
    )


def _get_user_or_404(db: Session, user_id: int) -> models.User:
    user = db.query(models.User).filter(models.User.id == user_id).first()
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")
    return user


# -----------------------------------------------------------------------------
# PUBLIC
# -----------------------------------------------------------------------------
@public_router.get("/auth/registration-status")
def registration_status(db: Session = Depends(get_db)):
    """Self-registration is open only while the installation has no accounts.

    The first person to register becomes the administrator; after that, new
    accounts are created by an administrator on the Admin page.
    """
    return {"open": db.query(models.User.id).first() is None}


# -----------------------------------------------------------------------------
# ADMIN ONLY
# -----------------------------------------------------------------------------
@router.get("/users", response_model=List[schemas.UserOut])
def list_users(db: Session = Depends(get_db)):
    """Every account, oldest first. Password hashes are never sent."""
    return db.query(models.User).order_by(models.User.id).all()


@router.post("/users", response_model=schemas.UserOut, status_code=status.HTTP_201_CREATED)
def create_user(
    body: schemas.AdminUserCreate,
    db: Session = Depends(get_db),
    admin: models.User = Depends(require_admin),
):
    """Create an account for a colleague (the admin chooses a first password)."""
    # Case-insensitive: Ali@x.com and ali@x.com are the same mailbox.
    taken = (
        db.query(models.User.id)
        .filter(func.lower(models.User.email) == body.email.lower())
        .first()
    )
    if taken:
        raise HTTPException(status_code=400, detail="An account with this email already exists")

    user = models.User(
        full_name=body.full_name,
        email=body.email,
        password_hash=hash_password(body.password),
        role=body.role,
        is_active=True,
        session_version=0,
    )
    db.add(user)
    _audit(db, admin, "create_user", user, f"Created a new {body.role} account.")
    db.commit()
    db.refresh(user)
    return user


@router.patch("/users/{user_id}", response_model=schemas.UserOut)
def update_user(
    user_id: int,
    body: schemas.AdminUserUpdate,
    db: Session = Depends(get_db),
    admin: models.User = Depends(require_admin),
):
    """Change a colleague's role, or disable / re-enable the account."""
    user = _get_user_or_404(db, user_id)

    new_role = body.role if body.role is not None else user.role
    new_active = body.is_active if body.is_active is not None else user.is_active
    if new_role == user.role and new_active == user.is_active:
        return user   # nothing to change

    # Rule 1: never lock yourself out.
    if user.id == admin.id and (new_role != models.ROLE_ADMIN or not new_active):
        raise HTTPException(
            status_code=400,
            detail="You cannot remove your own administrator access or disable "
                   "your own account. Ask another administrator to do it.",
        )

    # Rule 2: there must always be at least one active administrator.
    was_active_admin = user.role == models.ROLE_ADMIN and user.is_active
    stays_active_admin = new_role == models.ROLE_ADMIN and new_active
    if was_active_admin and not stays_active_admin and _active_admin_count(db) <= 1:
        raise HTTPException(
            status_code=400,
            detail="This is the last active administrator. Make someone else "
                   "an administrator first.",
        )

    if new_role != user.role:
        _audit(db, admin, "change_role", user, f"Role changed from {user.role} to {new_role}.")
        user.role = new_role

    if new_active != user.is_active:
        if new_active:
            _audit(db, admin, "enable_user", user, "Account enabled.")
        else:
            # End every open session of this person right now.
            user.session_version = int(user.session_version or 0) + 1
            _audit(db, admin, "disable_user", user, "Account disabled; open sessions ended.")
        user.is_active = new_active

    db.commit()
    db.refresh(user)
    return user


@router.post("/users/{user_id}/reset-password", response_model=schemas.UserOut)
def reset_password(
    user_id: int,
    body: schemas.AdminPasswordReset,
    db: Session = Depends(get_db),
    admin: models.User = Depends(require_admin),
):
    """Set a new password for a colleague and sign them out everywhere.

    The admin gives the new password to the colleague in person (not by
    email or chat), because this installation does not send emails.
    """
    user = _get_user_or_404(db, user_id)
    user.password_hash = hash_password(body.new_password)
    user.session_version = int(user.session_version or 0) + 1
    _audit(db, admin, "reset_password", user, "Password reset by an administrator; open sessions ended.")
    db.commit()
    db.refresh(user)
    return user


@router.get("/audit", response_model=List[schemas.AuditEventOut])
def recent_activity(
    limit: int = Query(50, ge=1, le=200),
    db: Session = Depends(get_db),
):
    """The most recent admin actions, newest first."""
    return (
        db.query(models.AuditEvent)
        .order_by(models.AuditEvent.id.desc())
        .limit(limit)
        .all()
    )
