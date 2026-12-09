# login_guard.py
# =============================================================================
# Brute-force protection for SentinelAI's OWN login page.
#
# SentinelAI detects brute-force attacks in other people's logs, so its own
# login must not be open to the same attack. This module counts failed logins
# and temporarily blocks a source that keeps guessing.
#
# Two limits, both over a rolling 15-minute window:
#
#   1. Same IP + same email:  5 failures  -> that pair is blocked for 15 minutes
#      (stops password guessing against one account)
#
#   2. Same IP, any email:   30 failures  -> that IP is blocked for 15 minutes
#      (stops password spraying: one password tried on many accounts)
#
# Why not lock the ACCOUNT itself, whatever the IP? Because then an attacker
# could lock out the real user on purpose just by typing wrong passwords for
# their email. Blocking by source keeps the real user able to sign in.
#
# A successful login clears the counter for that IP + email.
#
# State lives in memory (like live.py): it resets when the server restarts and
# is per-process. That is fine for one Uvicorn worker; several workers or
# servers would need a shared store such as Redis.
# =============================================================================

import threading
import time
from collections import deque
from typing import Deque, Dict, Tuple

WINDOW_SECONDS = 15 * 60       # failures older than this are forgotten
LOCK_SECONDS = 15 * 60         # how long a block lasts
MAX_FAILS_PER_ACCOUNT = 5      # per (IP, email)
MAX_FAILS_PER_IP = 30          # per IP, across all emails
MAX_TRACKED_KEYS = 10_000      # memory cap: oldest entries are dropped first


class LoginGuard:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._fails: Dict[Tuple[str, ...], Deque[float]] = {}
        self._blocked_until: Dict[Tuple[str, ...], float] = {}

    # ------------------------------------------------------------ helpers
    @staticmethod
    def _keys(ip: str, email: str):
        email = (email or "").strip().lower()
        return ("pair", ip, email), ("ip", ip)

    def _prune(self, key, now: float) -> Deque[float]:
        q = self._fails.get(key)
        if q is None:
            q = deque()
            self._fails[key] = q
        while q and now - q[0] > WINDOW_SECONDS:
            q.popleft()
        return q

    def _cap_memory(self) -> None:
        # Drop the oldest-used keys if an attacker floods us with new
        # IPs / emails, so this table can never grow without limit.
        while len(self._fails) > MAX_TRACKED_KEYS:
            self._fails.pop(next(iter(self._fails)))
        while len(self._blocked_until) > MAX_TRACKED_KEYS:
            self._blocked_until.pop(next(iter(self._blocked_until)))

    # ------------------------------------------------------------ public
    def seconds_blocked(self, ip: str, email: str) -> int:
        """0 if this IP + email may try to log in, else seconds left on the block."""
        now = time.monotonic()
        with self._lock:
            remaining = 0.0
            for key in self._keys(ip, email):
                until = self._blocked_until.get(key, 0.0)
                if until > now:
                    remaining = max(remaining, until - now)
                elif key in self._blocked_until:
                    del self._blocked_until[key]
            return int(remaining) + (1 if remaining % 1 else 0)

    def record_failure(self, ip: str, email: str) -> None:
        now = time.monotonic()
        with self._lock:
            pair_key, ip_key = self._keys(ip, email)
            for key, limit in ((pair_key, MAX_FAILS_PER_ACCOUNT), (ip_key, MAX_FAILS_PER_IP)):
                q = self._prune(key, now)
                q.append(now)
                if len(q) >= limit:
                    self._blocked_until[key] = now + LOCK_SECONDS
                    q.clear()
            self._cap_memory()

    def record_success(self, ip: str, email: str) -> None:
        with self._lock:
            pair_key, _ = self._keys(ip, email)
            self._fails.pop(pair_key, None)
            self._blocked_until.pop(pair_key, None)

    def reset(self) -> None:
        """Clear everything (used by tests)."""
        with self._lock:
            self._fails.clear()
            self._blocked_until.clear()


guard = LoginGuard()
