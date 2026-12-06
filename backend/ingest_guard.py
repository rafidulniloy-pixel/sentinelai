"""
ingest_guard.py - Protect the input door (POST /ingest/stream).

Checks, in order:
  1. API key (header X-Ingest-Key, value from env var INGEST_API_KEY)
  2. Request size (max events per request)
  3. Rate limit per key (token bucket)
  4. Each event: required fields, types, time format, allowed values

Valid events are passed on. Rejected events are recorded in an audit list
so the team can show what was blocked and why.

Usage in live.py (see the integration notes in the reply):
    from ingest_guard import IngestGuard
    guard = IngestGuard()
    ...
    def ingest_stream(body: dict, x_ingest_key: str = Header(default="")):
        good, rejected = guard.check(x_ingest_key, body.get("events", []))
"""

import os
import re
import time
from datetime import datetime
from typing import Dict, List, Tuple

from fastapi import HTTPException

MAX_EVENTS_PER_REQUEST = 500
RATE_PER_SECOND = 20.0       # sustained requests per second per key
RATE_BURST = 40.0            # bucket size
AUDIT_MAX = 1000             # keep the last N rejected records in memory

ALLOWED_STATUS = {"success", "fail"}
ALLOWED_TYPES = {"login", "connection", "api", "file"}
TIME_FMT = "%Y-%m-%d %H:%M:%S"
IPV4 = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$")
COUNTRY = re.compile(r"^[A-Z]{2}$")
REQUIRED = ("event_time", "source_ip", "event_type", "status")


def _valid_ip(ip: str) -> bool:
    m = IPV4.match(ip)
    return bool(m) and all(0 <= int(g) <= 255 for g in m.groups())


def validate_event(ev) -> Tuple[bool, str]:
    """Return (ok, reason). reason is empty when ok."""
    if not isinstance(ev, dict):
        return False, "not an object"
    for key in REQUIRED:
        if key not in ev or ev[key] in (None, ""):
            return False, f"missing {key}"

    try:
        datetime.strptime(str(ev["event_time"]), TIME_FMT)
    except ValueError:
        return False, "bad event_time format"

    if not isinstance(ev["source_ip"], str) or not _valid_ip(ev["source_ip"]):
        return False, "bad source_ip"
    if ev["status"] not in ALLOWED_STATUS:
        return False, "bad status"
    if ev["event_type"] not in ALLOWED_TYPES:
        return False, "bad event_type"

    username = ev.get("username")
    if username is not None and (not isinstance(username, str) or len(username) > 128):
        return False, "bad username"

    port = ev.get("port")
    if port is not None and (not isinstance(port, int) or not 0 <= port <= 65535):
        return False, "bad port"

    country = ev.get("country")
    if country is not None and (not isinstance(country, str) or not COUNTRY.match(country)):
        return False, "bad country (use 2-letter code)"

    for num in ("records", "bytes_out"):
        val = ev.get(num)
        if val is not None and (not isinstance(val, int) or val < 0):
            return False, f"bad {num}"

    return True, ""


class IngestGuard:
    def __init__(self):
        self.api_key = os.environ.get("INGEST_API_KEY", "")
        self._buckets: Dict[str, Tuple[float, float]] = {}   # key -> (tokens, last)
        self.audit: List[dict] = []

    def _check_key(self, key: str) -> None:
        if not self.api_key:
            raise HTTPException(503, "INGEST_API_KEY is not set on the server")
        if key != self.api_key:
            self._log("request", "bad api key")
            raise HTTPException(401, "invalid ingest key")

    def _check_rate(self, key: str) -> None:
        now = time.monotonic()
        tokens, last = self._buckets.get(key, (RATE_BURST, now))
        tokens = min(RATE_BURST, tokens + (now - last) * RATE_PER_SECOND)
        if tokens < 1:
            self._buckets[key] = (tokens, now)
            self._log("request", "rate limit exceeded")
            raise HTTPException(429, "too many requests, slow down")
        self._buckets[key] = (tokens - 1, now)

    def _log(self, where: str, reason: str, detail=None) -> None:
        self.audit.append({
            "at": datetime.utcnow().isoformat(),
            "where": where,
            "reason": reason,
            "detail": detail,
        })
        if len(self.audit) > AUDIT_MAX:
            del self.audit[: len(self.audit) - AUDIT_MAX]

    def check(self, key: str, events) -> Tuple[list, list]:
        """
        Run all checks. Returns (good_events, rejected) where rejected is a
        list of {index, reason}. Raises HTTPException for request-level failures.
        """
        self._check_key(key)
        self._check_rate(key)

        if not isinstance(events, list):
            raise HTTPException(422, "events must be a list")
        if len(events) > MAX_EVENTS_PER_REQUEST:
            self._log("request", "too many events", len(events))
            raise HTTPException(413, f"max {MAX_EVENTS_PER_REQUEST} events per request")

        good, rejected = [], []
        for i, ev in enumerate(events):
            ok, reason = validate_event(ev)
            if ok:
                good.append(ev)
            else:
                rejected.append({"index": i, "reason": reason})
                self._log("event", reason, i)
        return good, rejected
