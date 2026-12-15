"""
SentinelAI — live streaming detection (CSE 499B).

    replay / agent  --POST /ingest/stream-->  RollingWindow
                                                   |
                                             window detectors
                                                   |
                                        dedup  -->  WebSocket /ws/live  --> browser

Notes for the report:

  * The offline path (/logs/upload -> /detect) is untouched. Batch and stream
    share the detection THRESHOLDS, not the plumbing, so a bug here can never
    break the working 499A system.

  * Thresholds below are copied from detection.py deliberately, so this file
    runs even if detection.py changes. Extracting one shared core that both
    paths import is a planned next step. State this openly in the report
    rather than hiding the duplication.

  * Deduplication is what keeps the feed readable. Without it, one brute-force
    attack produces hundreds of identical rows.
"""

from __future__ import annotations

import asyncio
import json
import os
import secrets
from collections import defaultdict, deque
from datetime import datetime, timezone
from typing import Any, Deque, Dict, List, Optional

import jwt
from fastapi import APIRouter, Depends, Header, HTTPException, WebSocket, WebSocketDisconnect
from pydantic import BaseModel, Field

import auth          # importing auth also loads sentinelai/.env
import models
from database import SessionLocal
import ledger       # tamper-evident alert ledger (ledger.py)

router = APIRouter()


# ----------------------------------------------------------------- security
#
# Two kinds of caller, two kinds of lock:
#
#   * /ingest/stream and /ingest/reset are called by a MACHINE (a log shipper,
#     the replay tool, curl). A machine runs for days, so a 60-minute login
#     token does not fit. It sends a long-lived API key in the X-API-Key header.
#
#   * /ws/live is opened by a PERSON on the /live page. Browsers cannot attach
#     an Authorization header to a WebSocket, so the page sends its login token
#     as the FIRST message. Until that token checks out, the socket receives
#     nothing and is closed.

MIN_KEY_LENGTH = 32          # shorter keys are too easy to guess
MAX_BATCH_EVENTS = 1000      # one request cannot flood the rolling window
WS_AUTH_TIMEOUT = 5          # seconds the browser has to send its token
ACCOUNT_RECHECK_SECONDS = 60.0   # how often an open socket re-checks its account


def require_ingest_key(x_api_key: Optional[str] = Header(default=None)) -> None:
    """Allow the request only if X-API-Key matches INGEST_API_KEY.

    Fails CLOSED: if the server has no usable key configured, live ingest is
    switched off entirely instead of being left open.
    """
    expected = (os.getenv("INGEST_API_KEY") or "").strip()
    if len(expected) < MIN_KEY_LENGTH:
        raise HTTPException(
            status_code=503,
            detail="Live ingest is disabled: set a long INGEST_API_KEY in sentinelai/.env",
        )
    # compare_digest takes the same time whether the first or last character
    # is wrong, so an attacker cannot guess the key one character at a time.
    if not x_api_key or not secrets.compare_digest(x_api_key.encode(), expected.encode()):
        raise HTTPException(status_code=401, detail="Invalid or missing API key")


def _user_from_token(token: str):
    """Return the user a login token belongs to, or None if it is not valid.

    Uses the same check as every other page (auth.check_token), so a disabled
    account or a token from before a password reset is refused here too.
    """
    db = SessionLocal()
    try:
        user, _reason = auth.check_token(db, token)
        return user
    finally:
        db.close()


def _token_expiry(token: str) -> Optional[float]:
    """The token's expiry as a Unix timestamp, or None if it has none."""
    try:
        payload = jwt.decode(token, auth.SECRET_KEY, algorithms=[auth.ALGORITHM])
        exp = payload.get("exp")
        return float(exp) if exp is not None else None
    except Exception:
        return None


async def _close_expired(websocket: WebSocket) -> None:
    """Tell the page its login has expired, then close with 1008.

    The /live page treats 1008 as "log in again" and goes to the login screen
    instead of switching to demo data.
    """
    try:
        await websocket.send_text(json.dumps({"type": "error", "error": "unauthorized",
                                              "reason": "session expired"}))
        await websocket.close(code=1008)   # 1008 = policy violation (OWASP advice)
    except Exception:
        pass

# ------------------------------------------------------------------ thresholds
# Shared with detection.py through thresholds.py, so the live feed and
# uploaded logs always apply the same rules. thresholds.py also refuses to
# start if WINDOW_SECONDS is shorter than the longest detector look-back
# (a 900 s window once silently broke Impossible Travel).
from thresholds import (
    BRUTE_FORCE_FAILS, BRUTE_FORCE_WINDOW,
    STUFFING_USERS, STUFFING_WINDOW,
    SPRAY_USERS, SPRAY_WINDOW,
    TRAVEL_WINDOW,
    PORTSCAN_PORTS, PORTSCAN_WINDOW,
    SUSPICIOUS_FAILS, SUSPICIOUS_WINDOW,
    OFFHOURS_START, OFFHOURS_END,
    WINDOW_SECONDS,               # how much history the window keeps
)

DEDUP_SECONDS = 600           # one alert per (attack, subject) per 10 minutes

MITRE = {
    "Brute Force": "T1110",
    "Password Spraying": "T1110.003",
    "Credential Stuffing": "T1110.004",
    "Impossible Travel": "T1078",
    "Port Scanning": "T1046",
}

ACTIONS = {
    "Brute Force": "Block the source IP and force a password reset on this account.",
    "Password Spraying": "Enable MFA and review the targeted accounts for a weak shared password.",
    "Credential Stuffing": "Check these accounts against known breach lists and force resets.",
    "Impossible Travel": "Treat the account as compromised. Revoke sessions, then reset.",
    "Port Scanning": "Confirm which services are exposed and close what is not needed.",
    "Suspicious Failed Logins": "Watch this IP. If the rate rises it becomes a brute-force case.",
    "Off-Hours Login": "Informational. Confirm with the user if this is unusual for them.",
}


# ----------------------------------------------------------------- data model

class StreamEvent(BaseModel):
    # Length limits stop one oversized field from eating server memory.
    event_time: Optional[str] = Field(default=None, max_length=64)
    source_ip: str = Field(max_length=64)
    username: Optional[str] = Field(default=None, max_length=256)
    event_type: Optional[str] = Field(default=None, max_length=64)
    status: Optional[str] = Field(default=None, max_length=64)
    port: Optional[int] = Field(default=None, ge=0, le=65535)
    country: Optional[str] = Field(default=None, max_length=64)
    password_sig: Optional[str] = Field(default=None, max_length=256)


class StreamBatch(BaseModel):
    events: List[StreamEvent] = Field(max_length=MAX_BATCH_EVENTS)


def _parse_time(value: Optional[str]) -> datetime:
    if not value:
        return datetime.now(timezone.utc)
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return datetime.now(timezone.utc)
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


# --------------------------------------------------------------- rolling window

class RollingWindow:
    """Keeps the most recent WINDOW_SECONDS of events in memory.

    This is the whole trick behind live detection. The detectors already work
    on time windows ("5 failures in 60 seconds"). Previously the window was
    filled by a database query. Now it is filled by whatever just arrived.
    """

    def __init__(self, seconds: int = WINDOW_SECONDS) -> None:
        self.seconds = seconds
        self._events: Deque[Dict[str, Any]] = deque()
        self.total_seen = 0

    def add(self, event: Dict[str, Any]) -> None:
        self._events.append(event)
        self.total_seen += 1
        self._evict()

    def _evict(self) -> None:
        if not self._events:
            return
        newest = self._events[-1]["ts"]
        while self._events:
            age = (newest - self._events[0]["ts"]).total_seconds()
            if age > self.seconds:
                self._events.popleft()
            else:
                break

    def within(self, seconds: int, ref: Optional[datetime] = None) -> List[Dict[str, Any]]:
        """Events in the last `seconds`, measured back from `ref`.

        `ref` defaults to the newest event. It matters during replay: if a
        whole batch is evaluated only from the batch's newest timestamp, any
        attack that completed earlier inside that batch is already outside
        the lookback and is never detected. Evaluating per event fixes it.
        """
        if not self._events:
            return []
        point = ref or self._events[-1]["ts"]
        return [
            e for e in self._events
            if 0 <= (point - e["ts"]).total_seconds() <= seconds
        ]


# -------------------------------------------------------------- the detectors

# --------------------------------------------------- event normalisation
#
# Every detector below needs two answers about an event: is it a LOGIN, and
# did it SUCCEED or FAIL? This is the same split that Elastic (ECS:
# event.category=authentication + event.outcome) and OCSF use: translate each
# source's own words into one small vocabulary when the event ARRIVES, then
# let every detector read only that vocabulary.
#
# Before December 2026 each detector guessed from the raw `status` text. That
# missed the parser's own format (login_failed + "bad_password" / "HTTP 401"),
# so Brute Force, Spraying, Stuffing and Suspicious Failed Logins never fired
# on real logs; it also counted firewall "denied" connections as failed logins
# (false Brute Force) and failed logins from abroad as Impossible Travel.

FAILURE_WORDS = {"fail", "failed", "failure", "denied", "invalid", "rejected",
                 "unauthorized", "bad_password", "wrong_password",
                 "http 401", "http 403", "401", "403"}
SUCCESS_WORDS = {"success", "succeeded", "ok", "accepted", "allowed",
                 "http 200", "200"}
AUTH_HINTS = ("login", "logon", "signin", "sign_in", "auth")


def auth_outcome(event_type: Optional[str], status: Optional[str]) -> Optional[str]:
    """'failure', 'success', or None when the event is not a login.

    1. The parser's own types decide first (same rule as detection.py).
    2. Other senders: the event_type must name a login (e.g. "login",
       "ssh_login", "authentication"); then the status says how it went.
    3. Anything else -- a network connection, a firewall deny, an event with
       no type -- is NOT a login, whatever its status says.
    """
    kind = (event_type or "").strip().lower()
    word = (status or "").strip().lower()
    if kind == "login_failed":
        return "failure"
    if kind == "login_success":
        return "success"
    if kind and any(hint in kind for hint in AUTH_HINTS):
        if word in FAILURE_WORDS:
            return "failure"
        if word in SUCCESS_WORDS:
            return "success"
    return None


def _outcome(e: Dict[str, Any]) -> Optional[str]:
    # Set once at ingest; worked out here for events that skipped ingest.
    if "auth" in e:
        return e["auth"]
    return auth_outcome(e.get("event_type"), e.get("status"))


def _failed(e: Dict[str, Any]) -> bool:
    return _outcome(e) == "failure"


def _login_ok(e: Dict[str, Any]) -> bool:
    return _outcome(e) == "success"


def detect_window(window: RollingWindow,
                  new_event: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    """Run every window detector as of `new_event`'s moment.

    Called once per arriving event, not once per batch -- see RollingWindow.within.
    """
    found: List[Dict[str, Any]] = []
    ref = new_event["ts"] if new_event else None

    # --- 1. brute force: many failures, one IP, one account, short window
    recent = window.within(BRUTE_FORCE_WINDOW, ref)
    pairs: Dict[tuple, int] = defaultdict(int)
    for e in recent:
        if _failed(e):
            pairs[(e["source_ip"], e.get("username") or "-")] += 1
    for (ip, user), n in pairs.items():
        if n >= BRUTE_FORCE_FAILS:
            found.append(_alert(
                "Brute Force", ip, user, 92,
                f"{n} failed logins in {BRUTE_FORCE_WINDOW}s from one IP against one account",
                recent, ip,
            ))

    # --- 2 and 3. spraying vs stuffing: many accounts from one IP.
    #     Same shape, told apart by the password signature.
    longer = window.within(SPRAY_WINDOW, ref)
    by_ip: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for e in longer:
        if _failed(e):
            by_ip[e["source_ip"]].append(e)
    for ip, events in by_ip.items():
        users = {e.get("username") for e in events if e.get("username")}
        sigs = {e.get("password_sig") for e in events if e.get("password_sig")}
        if len(users) >= SPRAY_USERS:
            if len(sigs) == 1:
                found.append(_alert(
                    "Password Spraying", ip, f"{len(users)} accounts", 82,
                    f"{len(users)} usernames tried with one identical password "
                    f"signature in {SPRAY_WINDOW // 60}m",
                    longer, ip,
                ))
            elif len(sigs) > 1:
                found.append(_alert(
                    "Credential Stuffing", ip, f"{len(users)} accounts", 85,
                    f"{len(users)} usernames, {len(sigs)} different password "
                    f"signatures, {STUFFING_WINDOW // 60}m window",
                    longer, ip,
                ))

    # --- 4. port scanning: many distinct ports from one IP
    scan = window.within(PORTSCAN_WINDOW, ref)
    ports_by_ip: Dict[str, set] = defaultdict(set)
    for e in scan:
        if e.get("port"):
            ports_by_ip[e["source_ip"]].add(e["port"])
    for ip, ports in ports_by_ip.items():
        if len(ports) >= PORTSCAN_PORTS:
            found.append(_alert(
                "Port Scanning", ip, "-", 70,
                f"{len(ports)} distinct ports probed in {PORTSCAN_WINDOW}s",
                scan, ip,
            ))

    # --- 5. impossible travel: one account, two countries, short window
    travel = window.within(TRAVEL_WINDOW, ref)
    countries: Dict[str, set] = defaultdict(set)
    last_ip: Dict[str, str] = {}
    for e in travel:
        user, country = e.get("username"), e.get("country")
        # Only SUCCESSFUL sign-ins: failed guesses from abroad do not mean the
        # account was used from two places (same rule as detection.py).
        if user and country and _login_ok(e):
            countries[user].add(country)
            last_ip[user] = e["source_ip"]
    for user, seen in countries.items():
        if len(seen) >= 2:
            found.append(_alert(
                "Impossible Travel", last_ip.get(user, "-"), user, 88,
                f"Same account signed in from {' and '.join(sorted(seen))} "
                f"within an hour",
                travel, last_ip.get(user, "-"),
            ))

    # --- 6. suspicious failures: below brute-force, still worth a Medium.
    #
    # Two rules keep this from becoming noise, both found in rehearsal:
    #
    #   a) Suppression must look at alerts fired in an EARLIER batch too.
    #      Otherwise the loud alert is deduped away, `found` looks empty,
    #      and the Medium duplicate slips out one batch later.
    #
    #   b) It must mean SLOW failures. Firing on the first 3 failures of a
    #      fast burst raises a Medium moments before the High -- two alerts
    #      for one attack. This detector's real job is the low-and-slow
    #      attempt that the burst thresholds are designed to miss.
    loud_ips = {a["source_ip"] for a in found}
    loud_ips |= _recently_loud_ips()
    mild = window.within(SUSPICIOUS_WINDOW, ref)
    fails_by_ip: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for e in mild:
        if _failed(e):
            fails_by_ip[e["source_ip"]].append(e)

    for ip, events in fails_by_ip.items():
        if len(events) < SUSPICIOUS_FAILS or ip in loud_ips:
            continue
        span = (events[-1]["ts"] - events[0]["ts"]).total_seconds()
        if span <= BRUTE_FORCE_WINDOW:
            continue  # a fast burst -- let the brute-force detector own it
        # Many accounts from one IP is spraying or stuffing, and those
        # detectors own it. This one is specifically about ONE account being
        # probed slowly, which is the case every other detector misses.
        users = {e.get("username") for e in events if e.get("username")}
        if len(users) > 1:
            continue
        target = next(iter(users), "-")
        found.append(_alert(
            "Suspicious Failed Logins", ip, target, 45,
            f"{len(events)} failed logins against one account spread over "
            f"{int(span // 60)}m — slow enough to stay under the "
            f"brute-force threshold",
            mild, ip,
        ))

    # --- 7. off-hours login: informational, produces the Low band.
    #
    # Only real sign-ins count. Without the event_type guard, a port scan's
    # successful TCP connects at 3am each produced their own Low alert.
    for e in ([new_event] if new_event else []):
        if _login_ok(e):
            hour = e["ts"].hour
            if OFFHOURS_START <= hour < OFFHOURS_END:
                found.append(_alert(
                    "Off-Hours Login", e["source_ip"], e.get("username") or "-", 20,
                    f"Successful sign-in at {e['ts'].strftime('%H:%M')}",
                    [e], e["source_ip"],
                    # Dedup on the ACCOUNT, not the IP: one person on a mobile
                    # network changes IP constantly and would otherwise
                    # generate an endless stream of identical Low alerts.
                    dedup_on=e.get("username") or e["source_ip"],
                ))

    return found


def _alert(attack: str, ip: str, user: str, score: int,
           evidence: str, pool: List[Dict[str, Any]], focus_ip: str,
           dedup_on: Optional[str] = None) -> Dict[str, Any]:
    country = next(
        (e.get("country") for e in reversed(pool)
         if e["source_ip"] == focus_ip and e.get("country")),
        None,
    )
    return {
        "attack_type": attack,
        "source_ip": ip,
        "username": user,
        "risk_score": score,
        "mitre": MITRE.get(attack),
        "evidence": evidence,
        "action": ACTIONS.get(attack, "Review this activity."),
        "country": country,
        "ai": None,   # reserved for ai_engine; escalation-only fusion
        "detected_at": datetime.now(timezone.utc).isoformat(),
        # what makes two of these "the same alert" for deduplication
        "_dedup_on": dedup_on or ip,
    }


# --------------------------------------------------------------- shared state

WINDOW = RollingWindow()
_last_fired: Dict[tuple, datetime] = {}
_hit_counts: Dict[tuple, int] = defaultdict(int)
_clients: List[WebSocket] = []
_alert_seq = 0

# The most recent alerts, so a page that opens (or reconnects) after an alert
# fired still sees it. Bounded, so memory can never grow without limit.
# Sent ONLY to a socket that has passed the login check. Cleared by
# /ingest/reset. In memory, like the rest of this module.
HISTORY_SIZE = 50
_recent_alerts: Deque[Dict[str, Any]] = deque(maxlen=HISTORY_SIZE)


# Attacks that silence the low-severity "Suspicious Failed Logins" for the
# same IP.
LOUD_ATTACKS = {"Brute Force", "Password Spraying", "Credential Stuffing"}


def _recently_loud_ips() -> set:
    """IPs that raised a higher-severity alert inside the dedup window."""
    now = datetime.now(timezone.utc)
    return {
        subject
        for (attack, subject), when in _last_fired.items()
        if attack in LOUD_ATTACKS and (now - when).total_seconds() < DEDUP_SECONDS
    }


def _dedup(alerts: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """One alert per (attack type, subject) per DEDUP_SECONDS, with a counter.

    The subject is usually the source IP, but Off-Hours Login dedups on the
    account instead -- see the note in detect_window.
    """
    global _alert_seq
    out: List[Dict[str, Any]] = []
    now = datetime.now(timezone.utc)

    for a in alerts:
        key = (a["attack_type"], a.pop("_dedup_on", a["source_ip"]))
        _hit_counts[key] += 1
        last = _last_fired.get(key)
        if last and (now - last).total_seconds() < DEDUP_SECONDS:
            continue
        _last_fired[key] = now
        _alert_seq += 1
        a["id"] = f"live-{_alert_seq}"
        a["hits"] = _hit_counts[key]
        _hit_counts[key] = 0
        out.append(a)

    return out


async def _broadcast(payload: Dict[str, Any]) -> None:
    dead: List[WebSocket] = []
    message = json.dumps(payload)
    for ws in _clients:
        try:
            await ws.send_text(message)
        except Exception:
            dead.append(ws)
    for ws in dead:
        if ws in _clients:
            _clients.remove(ws)


# ------------------------------------------------------ saving live alerts
#
# Live alerts used to exist only in memory, so the Dashboard, Incidents page,
# PDF report and Integrity ledger (which all read the database) never saw
# them. Each NEW alert (after deduplication) is now also written to the
# alerts table and chained into the tamper-evident ledger, so a live attack
# leaves permanent evidence. Evidence text starts with "[LIVE]" so a report
# shows where each alert came from.
#
# A database problem must never stop the live feed: an error is printed and
# the alert is still shown on /live.

# live.py and explain.py use different names for one attack; explain.py holds
# the MITRE details and plain-English text, so saved alerts use its name.
_EXPLAIN_NAME = {"Brute Force": "Brute Force Attack"}


def _risk_level(score: int) -> str:
    """Same bands as detection.py: High 71-100, Medium 31-70, Low 0-30."""
    if score >= 71:
        return "High"
    if score >= 31:
        return "Medium"
    return "Low"


def _save_alerts(alerts: List[Dict[str, Any]]) -> None:
    if not alerts:
        return
    db = SessionLocal()
    try:
        for a in alerts:
            row = models.Alert(
                attack_type=_EXPLAIN_NAME.get(a["attack_type"], a["attack_type"]),
                source_ip=a["source_ip"],
                username=a.get("username"),
                risk_level=_risk_level(a["risk_score"]),
                risk_score=a["risk_score"],
                evidence=f"[LIVE] {a['evidence']}",
                recommendation=a.get("action"),
                detected_at=datetime.now(),     # local clock, like uploaded logs
            )
            db.add(row)
            db.commit()
            db.refresh(row)
            ledger.record_alert(db, row)        # skips repeats by itself
    except Exception as exc:
        db.rollback()
        print(f"[live] could not save alert to the database: {exc}")
    finally:
        db.close()


# ------------------------------------------------------------------ endpoints

@router.post("/ingest/stream", dependencies=[Depends(require_ingest_key)])
async def ingest_stream(batch: StreamBatch) -> Dict[str, Any]:
    """Accept a batch of events from an agent or the replay tool."""
    fresh: List[Dict[str, Any]] = []
    for item in batch.events:
        event = item.model_dump()
        event["ts"] = _parse_time(event.pop("event_time", None))
        event["auth"] = auth_outcome(event.get("event_type"), event.get("status"))
        WINDOW.add(event)
        # Evaluate per event. Evaluating per batch skipped attacks that
        # completed early inside the batch -- caught in rehearsal.
        fresh.extend(_dedup(detect_window(WINDOW, event)))

    for alert in fresh:
        _recent_alerts.append(alert)
        await _broadcast({"type": "alert", "alert": alert})

    # Screen first, then permanent record (see "saving live alerts" above).
    _save_alerts(fresh)

    await _broadcast({"type": "stats", "events_seen": WINDOW.total_seen})

    # Feed the dashboard's raw-event ticker with the tail of this batch.
    # Real traffic, not decoration: it shows the volume the detectors are
    # filtering, which is what makes the alert count mean something.
    tail = batch.events[-4:]
    if tail:
        await _broadcast({
            "type": "events",
            "events": [
                {
                    "t": _parse_time(e.event_time).strftime("%H:%M:%S"),
                    "ip": e.source_ip,
                    "user": e.username or "-",
                    "ok": (e.status or "").lower() in {"success", "ok", "accepted"},
                }
                for e in reversed(tail)
            ],
        })

    return {
        "accepted": len(batch.events),
        "alerts": len(fresh),
        "events_seen": WINDOW.total_seen,
    }


@router.websocket("/ws/live")
async def ws_live(websocket: WebSocket) -> None:
    """Push alerts to the dashboard as they are detected.

    The browser must send {"type": "auth", "token": "<login token>"} as its
    first message within WS_AUTH_TIMEOUT seconds. Only then is it added to the
    list of clients that receive alerts.
    """
    await websocket.accept()
    token = None
    try:
        raw = await asyncio.wait_for(websocket.receive_text(), timeout=WS_AUTH_TIMEOUT)
        msg = json.loads(raw)
        if isinstance(msg, dict) and msg.get("type") == "auth":
            token = msg.get("token")
    except Exception:
        token = None

    if not token or _user_from_token(str(token)) is None:
        try:
            await websocket.send_text(json.dumps({"type": "error", "error": "unauthorized"}))
            await websocket.close(code=1008)   # 1008 = policy violation
        except Exception:
            pass
        return

    # A socket must not outlive the login that opened it (OWASP WebSocket
    # Security Cheat Sheet: close connections when the session expires). Each
    # wait below ends no later than the token's expiry time.
    expires_at = _token_expiry(str(token))

    await websocket.send_text(json.dumps({"type": "auth_ok"}))
    _clients.append(websocket)
    try:
        await websocket.send_text(json.dumps({
            "type": "stats",
            "events_seen": WINDOW.total_seen,
        }))
        # Catch-up: alerts that fired while this page was closed or
        # reconnecting, oldest first. Each keeps its "live-N" id, so the page
        # can skip any it already shows.
        await websocket.send_text(json.dumps({
            "type": "history",
            "alerts": list(_recent_alerts),
        }))
        while True:
            # The client does not send anything; waiting here keeps the
            # socket open and lets us notice a disconnect.
            if expires_at is not None:
                remaining = expires_at - datetime.now(timezone.utc).timestamp()
                if remaining <= 0:
                    if websocket in _clients:
                        _clients.remove(websocket)   # stop alerts first
                    await _close_expired(websocket)
                    return
                timeout = min(ACCOUNT_RECHECK_SECONDS, remaining)
            else:
                timeout = ACCOUNT_RECHECK_SECONDS
            try:
                await asyncio.wait_for(websocket.receive_text(), timeout=timeout)
            except asyncio.TimeoutError:
                # Every minute: is the account still allowed? An admin may
                # have disabled it or reset its password since it connected.
                if _user_from_token(str(token)) is None:
                    if websocket in _clients:
                        _clients.remove(websocket)
                    await _close_expired(websocket)
                    return
                continue   # loop back: either the token expired, or keep waiting
    except (WebSocketDisconnect, Exception):
        pass
    finally:
        if websocket in _clients:
            _clients.remove(websocket)


@router.post("/ingest/reset", dependencies=[Depends(require_ingest_key)])
async def ingest_reset() -> Dict[str, str]:
    """Clear the window between demo runs (machine-to-machine, API-key auth)."""
    global WINDOW
    WINDOW = RollingWindow()
    _last_fired.clear()
    _hit_counts.clear()
    _recent_alerts.clear()
    return {"status": "reset"}


@router.post("/live/clear")
async def live_clear(current_user: models.User = Depends(auth.get_current_user)) -> Dict[str, str]:
    """Clear the LIVE FEED for a signed-in user, so a demonstration can start
    from an empty screen.

    This empties the rolling window, the recent-alert history that is replayed
    to a page when it (re)connects, and the de-duplication state. Because the
    history is cleared on the server, the feed stays empty after a page refresh,
    which the browser-only "Clear" button could not do on its own.

    It deliberately does NOT delete anything from the database or the
    tamper-evident ledger: the permanent record of past alerts is untouched.
    This only clears what the live page shows going forward.
    """
    global WINDOW
    WINDOW = RollingWindow()
    _last_fired.clear()
    _hit_counts.clear()
    _recent_alerts.clear()
    await _broadcast({"type": "cleared"})
    return {"status": "cleared"}