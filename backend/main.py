# main.py
# =============================================================================
# SentinelAI - main API entry point
#
# This file wires together every part of the backend:
#   auth.py       - password hashing + JWT tokens
#   parsers.py    - CSV / JSON / Apache log parsing
#   detection.py  - the 5 rule-based attack detectors
#   ai_engine.py  - Isolation Forest anomaly layer + risk fusion
#   explain.py    - plain-language explanation generator
#   report.py     - PDF incident report builder
# =============================================================================

import os

from fastapi import FastAPI, Depends, HTTPException, Request, status, UploadFile, File
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response
from sqlalchemy.orm import Session

# --- Our own modules ---------------------------------------------------------
import ai_engine
import detection
import explain
import models
import parsers
import report
import schemas
from database import Base, engine, get_db
from auth import (
    DUMMY_PASSWORD_HASH,
    hash_password,
    verify_password,
    create_access_token,
    get_current_user,
)
from login_guard import guard as login_guard

# Create any database tables that do not exist yet.
Base.metadata.create_all(bind=engine)

# Add the Admin-panel columns to an older database and make sure an active
# administrator exists (migrations.py explains each step).
from migrations import upgrade_schema
upgrade_schema(engine)

app = FastAPI(
    title="SentinelAI API",
    description="AI-Powered Security Operations Assistant.",
    version="1.0.0",
)

# Allow our Next.js frontend (port 3000) to call this backend.
app.add_middleware(
    CORSMiddleware,
    # Comma-separated list. Default works both for normal development
    # (localhost:3000) and for the Caddy demo setup (sentinelai.internal).
    allow_origins=[
        o.strip()
        for o in os.getenv(
            "ALLOWED_ORIGINS", "http://localhost:3000,https://sentinelai.internal"
        ).split(",")
        if o.strip()
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# =============================================================================
# HEALTH CHECKS
# =============================================================================
@app.get("/")
def read_root():
    return {
        "status": "ok",
        "project": "SentinelAI",
        "message": "Backend is running. Setup successful!",
    }


@app.get("/health")
def health_check():
    return {"status": "healthy"}


# =============================================================================
# AUTHENTICATION  (MVP Feature 1)
# =============================================================================
@app.post("/auth/register", response_model=schemas.UserOut,
          status_code=status.HTTP_201_CREATED)
def register(user: schemas.UserCreate, db: Session = Depends(get_db)):
    """Create the FIRST account, which becomes the administrator.

    Registration is closed once any account exists (OWASP: deny by default).
    After that, an administrator creates accounts on the Admin page. This
    check comes BEFORE the "email already registered" check, so a stranger
    cannot use this form to find out which emails have accounts.
    The password is hashed, never stored in plain text.
    """
    if db.query(models.User.id).first() is not None:
        raise HTTPException(
            status_code=403,
            detail="Registration is closed. Ask your SentinelAI administrator "
                   "to create an account for you.",
        )

    new_user = models.User(
        full_name=user.full_name,
        email=user.email,
        password_hash=hash_password(user.password),
        role=models.ROLE_ADMIN,
    )
    db.add(new_user)
    db.commit()
    db.refresh(new_user)
    return new_user


@app.post("/auth/login", response_model=schemas.Token)
def login(credentials: schemas.LoginRequest, request: Request,
          db: Session = Depends(get_db)):
    """Check the credentials and return a JWT access token if they are correct.

    Brute-force protection (login_guard.py): after 5 wrong passwords for one
    email from one IP, or 30 from one IP in total, within 15 minutes, that
    source gets 429 Too Many Requests for 15 minutes.
    """
    client_ip = request.client.host if request.client else "unknown"

    wait = login_guard.seconds_blocked(client_ip, credentials.email)
    if wait:
        minutes = max(1, (wait + 59) // 60)
        raise HTTPException(
            status_code=429,
            detail=f"Too many failed login attempts. Try again in {minutes} minute"
                   f"{'' if minutes == 1 else 's'}.",
            headers={"Retry-After": str(wait)},
        )

    user = db.query(models.User).filter(models.User.email == credentials.email).first()
    # Always run one bcrypt check, even for an unknown email, so both cases take
    # the same time and the response time does not reveal which emails exist.
    password_ok = verify_password(
        credentials.password, user.password_hash if user else DUMMY_PASSWORD_HASH
    )
    if not user or not password_ok:
        login_guard.record_failure(client_ip, credentials.email)
        raise HTTPException(status_code=401, detail="Incorrect email or password")

    # Only said AFTER the correct password, so it reveals nothing to a guesser.
    if not user.is_active:
        raise HTTPException(
            status_code=403,
            detail="This account has been disabled. Ask your SentinelAI administrator.",
        )

    login_guard.record_success(client_ip, credentials.email)
    token = create_access_token(user.id, user.session_version)
    return {"access_token": token, "token_type": "bearer"}


@app.get("/auth/me", response_model=schemas.UserOut)
def get_me(current_user: models.User = Depends(get_current_user)):
    """A protected endpoint: only works with a valid token."""
    return current_user


# =============================================================================
# LOG UPLOAD AND PARSING  (MVP Feature 2)
# =============================================================================
@app.post("/logs/upload")
def upload_logs(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    """
    Accept a log file, parse it, and store every valid line in the database.

    Supported formats:
      .csv                  - our normalized CSV export
      .json / .jsonl        - JSON array or JSON Lines
      .log / .txt           - Apache / Nginx access log
    """
    # Read the uploaded bytes and decode to text.
    # errors="ignore" means one odd byte never crashes the whole upload.
    raw_text = file.file.read().decode("utf-8", errors="ignore")

    # parsers.py picks the correct parser based on the file extension.
    try:
        rows, skipped, format_name = parsers.parse_log_file(file.filename, raw_text)
    except ValueError as e:
        # A bad file is a user mistake, so return 400 with a clear message.
        raise HTTPException(status_code=400, detail=str(e))

    # Store every successfully parsed row.
    for row in rows:
        db.add(models.LogEntry(**row))
    db.commit()

    return {
        "message": "Upload complete",
        "format_detected": format_name,
        "rows_saved": len(rows),
        "rows_skipped": skipped,
    }


@app.get("/logs/count")
def count_logs(
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    """How many log entries are currently stored (used by the dashboard)."""
    return {"total_log_entries": db.query(models.LogEntry).count()}


# =============================================================================
# THREAT DETECTION  (MVP Feature 3) - rule engine + Isolation Forest AI
# =============================================================================
@app.post("/detect")
def run_detection(
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    """
    Run the full detection pipeline:
      1. Five rule-based detectors create alerts.
      2. The Isolation Forest AI layer scores every IP and fuses its opinion
         into those alerts (escalation-only: it can raise risk, never lower it).
    """
    rule_summary = detection.run_all(db)
    ai_summary = ai_engine.run_ai(db)
    return {"rules": rule_summary, "ai": ai_summary}


# =============================================================================
# ALERTS + AI EXPLANATION  (MVP Features 4 and 5)
# =============================================================================
@app.get("/alerts")
def list_alerts(
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    """
    Return every alert, highest risk first.

    Each alert also carries an 'explanation' object generated on the fly, so
    the dashboard can instantly answer "Why is this High risk?".
    """
    alerts = db.query(models.Alert).order_by(models.Alert.risk_score.desc()).all()
    return [
        {
            "id": a.id,
            "attack_type": a.attack_type,
            "source_ip": a.source_ip,
            "username": a.username,
            "risk_level": a.risk_level,
            "risk_score": a.risk_score,
            "evidence": a.evidence,
            "recommendation": a.recommendation,
            "detected_at": a.detected_at.isoformat() if a.detected_at else None,
            "explanation": explain.generate_explanation(a),
        }
        for a in alerts
    ]


@app.get("/alerts/{alert_id}/explain")
def explain_alert(
    alert_id: int,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    """
    Explain ONE specific alert.

    Matches the 'Generate AI Explanation' use case in our CO2 use-case diagram.
    """
    alert = db.query(models.Alert).filter(models.Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")

    return {
        "alert_id": alert.id,
        "attack_type": alert.attack_type,
        "risk_level": alert.risk_level,
        "risk_score": alert.risk_score,
        "explanation": explain.generate_explanation(alert),
    }


# =============================================================================
# PDF INCIDENT REPORT  (MVP Feature 6)
# =============================================================================
@app.get("/reports/pdf")
def download_report(
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    """Generate the PDF incident report and send it to the browser as a download."""
    # Most dangerous first, so the report reads top-down by severity.
    alerts = db.query(models.Alert).order_by(models.Alert.risk_score.desc()).all()

    if not alerts:
        raise HTTPException(
            status_code=404,
            detail="No alerts found. Run detection before generating a report.",
        )

    total_logs = db.query(models.LogEntry).count()
    pdf_bytes = report.build_pdf(alerts, total_logs)

    # "attachment" tells the browser to download rather than display the file.
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": "attachment; filename=SentinelAI_Incident_Report.pdf"
        },
    )

from live import router as live_router
app.include_router(live_router)

from ledger import router as ledger_router
app.include_router(ledger_router)

from incidents import router as incidents_router
app.include_router(incidents_router)

from admin import router as admin_router, public_router as admin_public_router
app.include_router(admin_router)
app.include_router(admin_public_router)
