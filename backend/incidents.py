"""
SentinelAI — Incident Correlation API (CSE 499B).

WHAT THIS IS
------------
Alerts come in one at a time. A real break-in produces several of them --
a scan, a suspicious address, a login that finally worked, a user becoming
root. Shown separately they look like four unrelated problems.

This file joins the ones that are really the same attack into a single
INCIDENT with a timeline, so an analyst reads one story instead of four
fragments.

WHY IT MATTERS
--------------
On a published multi-stage intrusion, Wazuh (default rules) produced 11,686
alerts during the attack window. The same attack, correlated, is one
incident. The failure of existing tools is not detection -- it is that the
two alerts that mattered were indistinguishable from eleven thousand others.

WHERE THE LOGIC LIVES
---------------------
Not here. The grouping is in eval/correlate.py, which is a pure function:
alerts in, incidents out, no database and no printing. The same file serves
the evaluation harness and this API, so a change proven on labelled data is
the same change that ships. This file only translates database rows into
the shape correlate() expects, and the result back into JSON.

THE HONEST LIMIT -- say this before anyone asks
-----------------------------------------------
Correlation joins alerts that share an actor (address, username or machine)
within one hour. Two different people behind one office address, acting at
the same time, would be joined into one incident. The dataset we measured on
had no such case, so that false-join rate is untested.

Wire it into main.py with two lines:

    from incidents import router as incidents_router
    app.include_router(incidents_router)
"""

from __future__ import annotations

import os
import sys
from typing import Any, Dict, List

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from database import get_db
import models
from auth import get_current_user

# ---------------------------------------------------------------- correlate
#
# correlate.py lives in eval/, one directory up and across. We add that folder
# to the import path rather than keeping a second copy, because two copies
# drift apart and then the thing we measured is not the thing we ship.
#
# The import is guarded: if it fails, the endpoint reports the problem
# instead of the whole backend refusing to start.

_BACKEND_DIR = os.path.dirname(os.path.abspath(__file__))
_EVAL_DIR = os.path.join(os.path.dirname(_BACKEND_DIR), "eval")
if _EVAL_DIR not in sys.path:
    sys.path.insert(0, _EVAL_DIR)

try:
    from correlate import correlate as _correlate
    CORRELATE_ERROR = None
except Exception as exc:                      # pragma: no cover
    _correlate = None
    CORRELATE_ERROR = "%s: %s" % (type(exc).__name__, exc)

# Every /incidents endpoint requires a logged-in user (router-level check,
# so new endpoints added here are protected automatically).
router = APIRouter(
    prefix="/incidents",
    tags=["incidents"],
    dependencies=[Depends(get_current_user)],
)


# ------------------------------------------------------------- translation


def alert_to_dict(alert: "models.Alert") -> Dict[str, Any]:
    """
    Turn one database alert into the shape correlate() understands.

    The evaluation version points at positions in an event list. A database
    row has no event list, so it states its addresses and usernames directly
    -- correlate() accepts either.
    """
    ips = {alert.source_ip} if alert.source_ip else set()
    users = {alert.username} if alert.username else set()

    reason = alert.evidence or ""
    if not reason:
        reason = "%s from %s" % (alert.attack_type, alert.source_ip or "unknown")

    return {
        "ts": alert.detected_at,
        "detector": alert.attack_type,
        "subject": alert.source_ip or alert.username or "unknown",
        "reason": str(reason)[:300],
        "hits": 1,
        "ips": ips,
        "users": users,
        "hosts": set(),
        "alert_id": alert.id,
        "risk_score": alert.risk_score,
    }


def incident_to_json(inc: Dict[str, Any]) -> Dict[str, Any]:
    """Make an incident safe to send over HTTP."""
    return {
        "id": inc["id"],
        "title": inc["title"],
        "risk": inc["risk"],
        "level": inc["level"],
        "risk_explanation": inc["risk_explanation"],
        "first_seen": inc["first_seen"].isoformat() if inc["first_seen"] else None,
        "last_seen": inc["last_seen"].isoformat() if inc["last_seen"] else None,
        "duration_seconds": inc["duration_seconds"],
        "detectors": inc["detectors"],
        "ips": inc["ips"],
        "users": inc["users"],
        "hosts": inc["hosts"],
        "alert_count": len(inc["alerts"]),
        "alert_ids": [a.get("alert_id") for a in inc["alerts"] if a.get("alert_id")],
        "timeline": [
            {
                "ts": step["ts"].isoformat() if step["ts"] else None,
                "detector": step["detector"],
                "reason": step["reason"],
            }
            for step in inc["timeline"]
        ],
    }


# ---------------------------------------------------------------- endpoints


def build_incidents(db: Session, window_minutes: int = 60) -> Dict[str, Any]:
    """
    Every alert in the database, grouped into incidents.

    A plain function, not an endpoint. Both endpoints below call it. Calling
    one endpoint from another looks tidy but breaks: FastAPI fills Query
    defaults only when IT calls the function, so a direct call hands the
    Query object itself through instead of the number.
    """
    if _correlate is None:
        return {
            "error": "Could not load eval/correlate.py",
            "detail": CORRELATE_ERROR,
            "looked_in": _EVAL_DIR,
            "incidents": [],
            "summary": {"alerts": 0, "incidents": 0, "reduction_percent": 0.0},
        }

    alerts = (db.query(models.Alert)
                .order_by(models.Alert.detected_at.asc())
                .all())

    usable = [a for a in alerts if a.detected_at is not None]
    skipped = len(alerts) - len(usable)

    incidents = _correlate([alert_to_dict(a) for a in usable],
                           [], window_minutes * 60)

    n_alerts, n_inc = len(usable), len(incidents)
    reduction = (100.0 * (n_alerts - n_inc) / n_alerts) if n_alerts else 0.0

    return {
        "incidents": [incident_to_json(i) for i in incidents],
        "summary": {
            "alerts": n_alerts,
            "incidents": n_inc,
            "reduction_percent": round(reduction, 1),
            "skipped_alerts_without_time": skipped,
            "window_minutes": window_minutes,
            "critical": sum(1 for i in incidents if i["level"] == "critical"),
            "high": sum(1 for i in incidents if i["level"] == "high"),
        },
    }


@router.get("")
@router.get("/")
def list_incidents(
    db: Session = Depends(get_db),
    window_minutes: int = Query(60, ge=1, le=1440,
                                description="How far apart two alerts can be "
                                            "and still be the same incident"),
) -> Dict[str, Any]:
    """All incidents, with their timelines."""
    return build_incidents(db, window_minutes)


@router.get("/summary")
def incident_summary(db: Session = Depends(get_db)) -> Dict[str, Any]:
    """Just the numbers, for the dashboard tiles."""
    return build_incidents(db)["summary"]