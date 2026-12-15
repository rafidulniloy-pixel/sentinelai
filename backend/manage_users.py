# manage_users.py
# =============================================================================
# Account tools for the person who runs the SERVER (not for the website).
#
# Use it when nobody can open the Admin page any more, for example:
#   * you forgot the administrator's password, or
#   * you just started a new client's SentinelAI and want to create its
#     administrator yourself before anyone else can open the register page.
#
# Only someone who can already run commands on the server can use this, so
# it does not weaken the website's security. Passwords are typed in hidden
# (nothing appears on screen) and are never printed or logged.
#
#   python manage_users.py list
#   python manage_users.py create-admin
#   python manage_users.py make-admin  someone@company.com
#   python manage_users.py reset-password someone@company.com
#
# Inside Docker (one client stack), put this in front:
#   docker compose -p <client> exec backend python manage_users.py list
# =============================================================================

import getpass
import sys

from pydantic import ValidationError

import models
import schemas
from auth import hash_password
from database import Base, SessionLocal, engine
from migrations import upgrade_schema

ACTOR = "server-console"


def _ask_password() -> str:
    first = getpass.getpass("New password (hidden, at least 8 characters): ")
    second = getpass.getpass("Type it again: ")
    if first != second:
        sys.exit("The two passwords are different. Nothing was changed.")
    try:
        schemas.AdminPasswordReset(new_password=first)
    except ValidationError as e:
        sys.exit("Password not accepted: " + e.errors()[0]["msg"].replace("Value error, ", ""))
    return first


def _find(db, email: str) -> models.User:
    user = db.query(models.User).filter(models.User.email == email).first()
    if user is None:
        sys.exit(f"No account with the email {email!r}.")
    return user


def cmd_list(db) -> None:
    users = db.query(models.User).order_by(models.User.id).all()
    if not users:
        print("No accounts yet. The first person to register becomes the administrator.")
        return
    for u in users:
        state = "active" if u.is_active else "DISABLED"
        print(f"{u.id:>4}  {u.role:<8} {state:<9} {u.email}  ({u.full_name})")


def cmd_create_admin(db) -> None:
    full_name = input("Full name: ").strip()
    email = input("Email: ").strip()
    password = _ask_password()
    try:
        data = schemas.UserCreate(full_name=full_name, email=email, password=password)
    except ValidationError as e:
        sys.exit("Not accepted: " + e.errors()[0]["msg"].replace("Value error, ", ""))
    if db.query(models.User).filter(models.User.email == data.email).first():
        sys.exit("An account with this email already exists. Use make-admin instead.")
    user = models.User(full_name=data.full_name, email=data.email,
                       password_hash=hash_password(data.password),
                       role=models.ROLE_ADMIN, is_active=True, session_version=0)
    db.add(user)
    db.add(models.AuditEvent(actor_email=ACTOR, action="create_user", target_email=user.email,
                             detail="Administrator created from the server console."))
    db.commit()
    print(f"Created administrator {user.email}. Self-registration is now closed.")


def cmd_make_admin(db, email: str) -> None:
    user = _find(db, email)
    user.role = models.ROLE_ADMIN
    user.is_active = True
    db.add(models.AuditEvent(actor_email=ACTOR, action="change_role", target_email=user.email,
                             detail="Made administrator (and enabled) from the server console."))
    db.commit()
    print(f"{user.email} is now an active administrator.")


def cmd_reset_password(db, email: str) -> None:
    user = _find(db, email)
    user.password_hash = hash_password(_ask_password())
    user.session_version = int(user.session_version or 0) + 1   # sign out everywhere
    db.add(models.AuditEvent(actor_email=ACTOR, action="reset_password", target_email=user.email,
                             detail="Password reset from the server console; open sessions ended."))
    db.commit()
    print(f"Password changed for {user.email}. Their open sessions have ended.")


def main() -> None:
    args = sys.argv[1:]
    Base.metadata.create_all(bind=engine)
    upgrade_schema(engine)
    db = SessionLocal()
    try:
        if args == ["list"]:
            cmd_list(db)
        elif args == ["create-admin"]:
            cmd_create_admin(db)
        elif len(args) == 2 and args[0] == "make-admin":
            cmd_make_admin(db, args[1])
        elif len(args) == 2 and args[0] == "reset-password":
            cmd_reset_password(db, args[1])
        else:
            print("Usage: python manage_users.py list | create-admin | "
                  "make-admin EMAIL | reset-password EMAIL")
            sys.exit(2)
    finally:
        db.close()


if __name__ == "__main__":
    main()
