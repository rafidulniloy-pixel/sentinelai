"""
SentinelAI — Tamper-Evident Alert Ledger (CSE 499B).

An append-only record where each entry carries a fingerprint of the entry
before it. Change one entry and every entry after it stops matching, so a
single edit forces an attacker to rewrite the whole book.

It lives in its OWN table. detection.run_all() deletes alerts, but it never
touches the ledger -- so your attack history survives every detection run.

Honest limit: a hash chain proves the book is internally consistent, not
that it is the original book. That is what seals are for -- the chain head
published outside the system, where an attacker cannot reach it.

Wire into main.py with:
    from ledger import router as ledger_router
    app.include_router(ledger_router)
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import Column, DateTime, Integer, String, Text, func
from sqlalchemy.orm import Session

from database import Base, engine, get_db
import models
from auth import get_current_user

# Every /integrity endpoint requires a logged-in user. Putting the check on
# the ROUTER (not on each function) means any endpoint added here later is
# protected automatically -- secure by default.
router = APIRouter(
    prefix="/integrity",
    tags=["integrity"],
    dependencies=[Depends(get_current_user)],
)

GENESIS_HASH = "0" * 64

EV_ALERT = "alert_recorded"
EV_DETECTION = "detection_run"
EV_CLEARED = "alerts_cleared"
EV_SEAL = "seal"


# --------------------------------------------------------------------- model

class LedgerEntry(Base):
    """One link in the chain. Never UPDATEd, never DELETEd."""

    __tablename__ = "ledger_entries"

    id = Column(Integer, primary_key=True, index=True)
    seq = Column(Integer, nullable=False, index=True)
    event_type = Column(String(32), nullable=False)
    summary = Column(Text, nullable=False)
    payload = Column(Text, nullable=False)
    prev_hash = Column(String(64), nullable=False)
    row_hash = Column(String(64), nullable=False, index=True)
    created_at = Column(DateTime, nullable=False)

    # Create this one table as soon as the file is imported.
#
# WHY: main.py calls Base.metadata.create_all() near the TOP of the file,
# but imports this module at the BOTTOM. By the time create_all() ran,
# LedgerEntry did not exist yet, so the table was never created and every
# endpoint failed with "no such table: ledger_entries".
#
# Doing it here makes the file self-contained -- it works no matter where
# it is imported. checkfirst=True means it is skipped if already present.
Base.metadata.create_all(bind=engine, tables=[LedgerEntry.__table__], checkfirst=True)


# ----------------------------------------------------------------- hashing

def canonical(payload: Dict[str, Any]) -> str:
    """One dict always becomes exactly one string.

    sort_keys matters: {"a":1,"b":2} and {"b":2,"a":1} are the same dict but
    different text. Without sorting, the same event could hash two ways and
    the chain would look broken.
    """
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)


def compute_hash(seq: int, event_type: str, payload_json: str,
                 created_at: datetime, prev_hash: str) -> str:
    """Fingerprint = previous fingerprint + this entry's contents.

    #########################################################################
    #  DO NOT CHANGE THE ORDER OR CONTENT OF THESE FIELDS.                  #
    #  Every stored hash was built from this exact recipe. Reorder them     #
    #  and every historical entry will report as tampered.                  #
    #########################################################################
    """
    body = "|".join([
        prev_hash,
        str(seq),
        event_type,
        payload_json,
        created_at.isoformat(),
    ])
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


# ------------------------------------------------------------------ writing

def _head(db: Session) -> Optional[LedgerEntry]:
    return db.query(LedgerEntry).order_by(LedgerEntry.seq.desc()).first()


def append(db: Session, event_type: str, summary: str,
           payload: Dict[str, Any]) -> LedgerEntry:
    """Add one link. The ONLY way entries are created."""
    head = _head(db)
    prev_hash = head.row_hash if head else GENESIS_HASH
    seq = (head.seq + 1) if head else 1

    created_at = datetime.now(timezone.utc).replace(tzinfo=None)
    payload_json = canonical(payload)

    entry = LedgerEntry(
        seq=seq,
        event_type=event_type,
        summary=summary,
        payload=payload_json,
        prev_hash=prev_hash,
        created_at=created_at,
        row_hash=compute_hash(seq, event_type, payload_json, created_at, prev_hash),
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return entry


def alert_fingerprint(alert: models.Alert) -> str:
    """A stable ID based on WHAT the alert is, not its row number.

    WHY NOT alert.id? run_all() deletes every alert and re-inserts, and
    SQLite then REUSES ids 1, 2, 3... so today's alert #1 is a different
    attack from yesterday's alert #1. Deduplicating on id would silently
    skip real alerts.
    """
    body = "|".join([
        str(alert.attack_type),
        str(alert.source_ip),
        str(alert.username),
        str(alert.risk_score),
        str(alert.detected_at),
        str(alert.evidence)[:200],
    ])
    return hashlib.sha256(body.encode("utf-8")).hexdigest()[:32]


def record_alert(db: Session, alert: models.Alert) -> Optional[LedgerEntry]:
    """Record one alert. Safe to call twice -- it skips repeats."""
    fp = alert_fingerprint(alert)
    if _already_recorded(db, fp):
        return None

    return append(
        db,
        EV_ALERT,
        f"{alert.attack_type} from {alert.source_ip} (risk {alert.risk_score})",
        {
            "fingerprint": fp,
            "alert_id": alert.id,          # reference only, NOT used for dedup
            "attack_type": alert.attack_type,
            "source_ip": alert.source_ip,
            "username": alert.username,
            "risk_level": getattr(alert, "risk_level", None),
            "risk_score": alert.risk_score,
            "evidence": alert.evidence,
            "detected_at": alert.detected_at,
        },
    )


def _already_recorded(db: Session, fingerprint: str) -> bool:
    needle = f'"fingerprint":"{fingerprint}"'
    hit = (
        db.query(LedgerEntry)
        .filter(LedgerEntry.event_type == EV_ALERT)
        .filter(LedgerEntry.payload.like(f"%{needle}%"))
        .first()
    )
    return hit is not None


# ---------------------------------------------------------------- verifying

def verify(db: Session) -> Dict[str, Any]:
    """Walk the chain and recompute every fingerprint.

    Reports the FIRST break, because everything after it is untrustworthy.
    """
    entries: List[LedgerEntry] = (
        db.query(LedgerEntry).order_by(LedgerEntry.seq.asc()).all()
    )

    checked_at = datetime.now(timezone.utc).isoformat()

    if not entries:
        return {
            "ok": True,
            "total_entries": 0,
            "head_hash": None,
            "broken_at": None,
            "reason": None,
            "checked_at": checked_at,
        }

    expected_prev = GENESIS_HASH
    expected_seq = 1

    for e in entries:
        # 1. is a link missing? a deleted row leaves a gap in seq
        if e.seq != expected_seq:
            gap = e.seq - expected_seq
            return _broken(e, entries, checked_at,
                           f"expected entry #{expected_seq} but found #{e.seq} -- "
                           f"{gap} entr{'y was' if gap == 1 else 'ies were'} deleted")

        # 2. does this link point at the one before it?
        if e.prev_hash != expected_prev:
            return _broken(e, entries, checked_at,
                           "this entry does not point at the previous one")

        # 3. do the contents still match the stored fingerprint?
        recomputed = compute_hash(e.seq, e.event_type, e.payload,
                                  e.created_at, e.prev_hash)
        if recomputed != e.row_hash:
            return _broken(e, entries, checked_at,
                           "the contents of this entry were changed after it was written")

        expected_prev = e.row_hash
        expected_seq += 1

    return {
        "ok": True,
        "total_entries": len(entries),
        "head_hash": entries[-1].row_hash,
        "broken_at": None,
        "reason": None,
        "checked_at": checked_at,
    }


def _broken(entry: LedgerEntry, entries: List[LedgerEntry],
            checked_at: str, reason: str) -> Dict[str, Any]:
    return {
        "ok": False,
        "total_entries": len(entries),
        "head_hash": entries[-1].row_hash,
        "broken_at": {
            "seq": entry.seq,
            "id": entry.id,
            "event_type": entry.event_type,
            "summary": entry.summary,
            "created_at": entry.created_at.isoformat() if entry.created_at else None,
        },
        "reason": reason,
        "checked_at": checked_at,
    }


# -------------------------------------------------------------------- seals

def create_seal(db: Session) -> Dict[str, Any]:
    """Publish the current chain head as a seal.

    A seal only matters once it leaves this system -- printed, emailed,
    posted somewhere. That outside copy is what an attacker cannot reach.
    """
    state = verify(db)
    if not state["ok"]:
        raise HTTPException(
            status_code=409,
            detail="Refusing to seal a broken chain. Investigate the break first.",
        )

    head = _head(db)
    entry = append(
        db,
        EV_SEAL,
        f"Seal over {state['total_entries']} entries",
        {
            "sealed_entries": state["total_entries"],
            "sealed_head": head.row_hash if head else GENESIS_HASH,
        },
    )
    return {
        "seal_id": entry.id,
        "seq": entry.seq,
        "seal": entry.row_hash[:16],
        "full_hash": entry.row_hash,
        "entries_covered": state["total_entries"],
        "created_at": entry.created_at.isoformat(),
    }


def last_seal(db: Session) -> Optional[Dict[str, Any]]:
    e = (
        db.query(LedgerEntry)
        .filter(LedgerEntry.event_type == EV_SEAL)
        .order_by(LedgerEntry.seq.desc())
        .first()
    )
    if not e:
        return None
    body = json.loads(e.payload)
    return {
        "seal": e.row_hash[:16],
        "full_hash": e.row_hash,
        "entries_covered": body.get("sealed_entries"),
        "created_at": e.created_at.isoformat(),
    }


# ---------------------------------------------------------------- endpoints

@router.get("/status")
def integrity_status(db: Session = Depends(get_db)) -> Dict[str, Any]:
    """Everything the UI panel needs, in one call."""
    state = verify(db)
    alerts_total = db.query(func.count(models.Alert.id)).scalar() or 0
    recorded = (
        db.query(func.count(LedgerEntry.id))
        .filter(LedgerEntry.event_type == EV_ALERT)
        .scalar()
        or 0
    )
    return {
        **state,
        "alerts_in_system": alerts_total,
        "alerts_recorded": recorded,
        "unrecorded": max(0, alerts_total - recorded),
        "last_seal": last_seal(db),
    }


@router.post("/verify")
def integrity_verify(db: Session = Depends(get_db)) -> Dict[str, Any]:
    return verify(db)


@router.post("/sync")
def integrity_sync(db: Session = Depends(get_db)) -> Dict[str, Any]:
    """Chain any alerts not yet recorded. Running it twice adds nothing."""
    alerts = db.query(models.Alert).order_by(models.Alert.id.asc()).all()
    added = 0
    for a in alerts:
        if record_alert(db, a) is not None:
            added += 1
    return {"added": added, "alerts_seen": len(alerts), **verify(db)}


@router.post("/seal")
def integrity_seal(db: Session = Depends(get_db)) -> Dict[str, Any]:
    return create_seal(db)


@router.get("/entries")
def integrity_entries(limit: int = 25, db: Session = Depends(get_db)) -> Dict[str, Any]:
    limit = max(1, min(limit, 200))
    rows = db.query(LedgerEntry).order_by(LedgerEntry.seq.desc()).limit(limit).all()
    return {
        "entries": [
            {
                "seq": r.seq,
                "event_type": r.event_type,
                "summary": r.summary,
                "hash": r.row_hash[:12],
                "prev_hash": r.prev_hash[:12],
                "created_at": r.created_at.isoformat() if r.created_at else None,
            }
            for r in rows
        ]
    }


@router.post("/record-detection-run")
def record_detection_run(alerts_found: int = 0,
                         db: Session = Depends(get_db)) -> Dict[str, Any]:
    entry = append(
        db, EV_DETECTION,
        f"Detection run produced {alerts_found} alerts",
        {"alerts_found": alerts_found},
    )
    return {"seq": entry.seq, "hash": entry.row_hash[:16]}