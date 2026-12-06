"""
live_store.py - Save live alerts to the existing PostgreSQL Alert table.

Same public API as before (AlertStore(session_factory, batch_size), add(), flush(),
id_map, risk_band) with these fixes:
  * add() only queues. It no longer writes to the database inside the request,
    so a slow database cannot stall event ingestion. pipeline.run_background()
    calls flush() every couple of seconds from a worker thread.
  * Restart-safe: after a restart id_map is empty, so a repeat alert looks up its
    existing row (same type, IP, user, detected_at) instead of inserting a duplicate.
  * A failed batch is rolled back and KEPT for the next flush (nothing is lost, the
    exception no longer escapes into the ingest request). Count in .errors.
  * Escalation-only in the database too: a repeat can raise risk_score/risk_level,
    never lower them.
  * Optional columns (hits, incident_id, rule_score) are written only if the model has them.
  * Model is a parameter (default: `from models import Alert` at first use), so the
    module can be tested without the whole backend.
"""

import json
import logging
import threading
from datetime import datetime, timezone
from typing import Callable, Dict, Optional

import sqlalchemy as sa

log = logging.getLogger("sentinel.live_store")

REQUIRED = ["attack_type", "source_ip", "username", "risk_level", "risk_score",
            "evidence", "recommendation", "detected_at"]
OPTIONAL = ["hits", "incident_id", "rule_score"]
_RANK = {"Low": 0, "Medium": 1, "High": 2}


def risk_band(score: int) -> str:
    if score >= 71:
        return "High"
    if score >= 31:
        return "Medium"
    return "Low"


def _default_model():
    from models import Alert  # adjust if your model lives elsewhere
    return Alert


def check_columns(Model=None) -> dict:
    """Run once against the real models.Alert (handoff step 3)."""
    Model = Model or _default_model()
    cols = {c.key: c for c in sa.inspect(Model).mapper.columns}
    missing = [n for n in REQUIRED if n not in cols]
    unfilled = [k for k, c in cols.items()
                if not c.nullable and not c.primary_key and c.default is None
                and c.server_default is None and k not in REQUIRED + OPTIONAL]
    return {"missing": missing, "optional_present": [n for n in OPTIONAL if n in cols],
            "required_but_unfilled": unfilled, "ok": not missing and not unfilled}


def _alert_id(alert: dict) -> str:
    return str(alert.get("id") or f"{alert.get('attack_type')}|{alert.get('source_ip')}|{alert.get('username')}")


class AlertStore:
    def __init__(self, session_factory: Callable, batch_size: int = 20, Model=None,
                 store_demo: bool = True, raise_errors: bool = False, extra_defaults: Optional[dict] = None):
        self.session_factory = session_factory
        self.batch_size = batch_size
        self.Model = Model or _default_model()
        self.store_demo = store_demo
        self.raise_errors = raise_errors
        self.extra_defaults = extra_defaults or {}
        mapper = sa.inspect(self.Model).mapper
        self._cols = {c.key: c for c in mapper.columns}
        self._pk = mapper.primary_key[0].key
        self.buffer: Dict[str, dict] = {}      # alert id -> newest version
        self.id_map: Dict[str, int] = {}       # live alert id -> database primary key
        self._lock = threading.RLock()
        self.saved = 0
        self.errors = 0

    # -- queue ----------------------------------------------------------------
    def add(self, alert: dict) -> bool:
        """Queue an alert (newest version of an id wins). True when a batch is ready."""
        if alert.get("demo") and not self.store_demo:
            return False
        with self._lock:
            self.buffer[_alert_id(alert)] = dict(alert)
            return len(self.buffer) >= self.batch_size

    def pending(self) -> int:
        return len(self.buffer)

    # -- helpers --------------------------------------------------------------
    def _dt(self, value):
        dt = value if isinstance(value, datetime) else datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        tz_col = getattr(self._cols["detected_at"].type, "timezone", False)
        if dt.tzinfo is not None and not tz_col:
            dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
        return dt

    def _values(self, alert: dict) -> dict:
        score = int(alert.get("risk_score") or 0)
        evidence = alert.get("evidence")
        if evidence is not None and not isinstance(evidence, str) and not isinstance(self._cols["evidence"].type, sa.JSON):
            evidence = json.dumps(evidence, ensure_ascii=False, default=str)
        if alert.get("demo") and isinstance(evidence, str) and not evidence.startswith("[DEMO]"):
            evidence = "[DEMO] " + evidence
        vals = {
            "attack_type": alert.get("attack_type", "Unknown"),
            "source_ip": alert.get("source_ip"),
            "username": alert.get("username"),
            "risk_level": risk_band(score),
            "risk_score": score,
            "evidence": evidence,
            "recommendation": alert.get("action") or alert.get("recommendation"),
            "detected_at": self._dt(alert["detected_at"]),
        }
        for name, src in (("hits", "hits"), ("incident_id", "incident_id"), ("rule_score", "rule_score")):
            if name in self._cols and alert.get(src) is not None:
                vals[name] = alert[src]
        return vals

    def _find_existing(self, session, vals):
        M = self.Model
        return (session.query(M)
                .filter(M.attack_type == vals["attack_type"], M.source_ip == vals["source_ip"],
                        M.username == vals["username"], M.detected_at == vals["detected_at"])
                .first())

    def _update(self, row, vals):
        if vals["risk_score"] > (row.risk_score or 0):      # escalation-only
            row.risk_score = vals["risk_score"]
        if _RANK.get(vals["risk_level"], 0) > _RANK.get(row.risk_level, 0):
            row.risk_level = vals["risk_level"]
        row.evidence = vals["evidence"]
        row.recommendation = vals["recommendation"]
        for name in OPTIONAL:
            if name in vals:
                setattr(row, name, vals[name])

    # -- write ----------------------------------------------------------------
    def flush(self) -> int:
        """Write all queued alerts. Returns how many were written (0 on failure)."""
        with self._lock:
            batch, self.buffer = self.buffer, {}
        if not batch:
            return 0
        session = None
        new_ids = {}
        try:
            session = self.session_factory()
            for aid, alert in batch.items():
                vals = self._values(alert)
                row = None
                db_id = self.id_map.get(aid)
                if db_id is not None:
                    row = session.get(self.Model, db_id)
                if row is None:
                    row = self._find_existing(session, vals)
                if row is None:
                    row = self.Model(**{**self.extra_defaults, **vals})
                    session.add(row)
                    session.flush()                      # get the new primary key
                else:
                    self._update(row, vals)
                new_ids[aid] = getattr(row, self._pk)
            session.commit()
            self.id_map.update(new_ids)                  # only after a successful commit
            self.saved += len(batch)
            return len(batch)
        except Exception:
            if session is not None:
                session.rollback()
            self.errors += 1
            log.exception("alert batch failed; %d alerts kept for retry", len(batch))
            with self._lock:
                for aid, a in batch.items():
                    self.buffer.setdefault(aid, a)       # newer versions already queued win
            if self.raise_errors:
                raise
            return 0
        finally:
            if session is not None:
                session.close()
