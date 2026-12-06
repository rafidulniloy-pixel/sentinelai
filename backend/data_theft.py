"""
data_theft.py - Detect unusually large data pulls by a valid account.

For each user, data is totalled in fixed windows (default 10 minutes).
A window fires when:
  1. its record count is at least MIN_RECORDS, AND
  2. it is at least FACTOR times the user's own recent median.
A user needs MIN_HISTORY quiet windows before the baseline is trusted.

Needs two optional event fields (default 0 if missing):
    records    - number of records returned
    bytes_out  - response size in bytes
Until the logs record these fields, this detector never fires.
"""

from collections import defaultdict, deque
from datetime import datetime, timedelta
from statistics import median
from typing import Deque, Dict, Optional, Tuple

TIME_FMT = "%Y-%m-%d %H:%M:%S"


class DataTheftDetector:
    def __init__(
        self,
        window: timedelta = timedelta(minutes=10),
        min_records: int = 500,
        factor: float = 5.0,
        min_history: int = 3,
        history_len: int = 24,
    ):
        self.window = window
        self.min_records = min_records
        self.factor = factor
        self.min_history = min_history
        self.history: Dict[str, Deque[int]] = defaultdict(
            lambda: deque(maxlen=history_len))
        # user -> (bucket_start, records, bytes, already_fired)
        self.current: Dict[str, Tuple[datetime, int, int, bool]] = {}

    def _bucket(self, when: datetime) -> datetime:
        seconds = int(self.window.total_seconds())
        ts = int(when.timestamp()) // seconds * seconds
        return datetime.fromtimestamp(ts, tz=when.tzinfo)

    def add(self, event: dict) -> Optional[dict]:
        """Feed one event. Returns an alert dict if a window fires, else None."""
        user = event.get("username")
        if not user or event.get("status") != "success":
            return None
        try:
            when = datetime.strptime(event["event_time"], TIME_FMT)
        except (KeyError, ValueError):
            return None

        records = int(event.get("records") or 0)
        size = int(event.get("bytes_out") or 0)
        bucket = self._bucket(when)

        prev = self.current.get(user)
        if prev is None or prev[0] != bucket:
            # New window: file the old total into the user's history.
            # (a window that already fired is NOT filed, so an attack cannot
            #  raise the user's own "normal" and hide the next one)
            if prev is not None and not prev[3]:
                self.history[user].append(prev[1])
            prev = (bucket, 0, 0, False)

        _, total_records, total_bytes, fired = prev
        total_records += records
        total_bytes += size

        alert = None
        if not fired and self._is_theft(user, total_records):
            fired = True
            alert = self._make_alert(user, event, bucket, total_records, total_bytes)

        self.current[user] = (bucket, total_records, total_bytes, fired)
        return alert

    def _is_theft(self, user: str, records: int) -> bool:
        if records < self.min_records:
            return False
        past = self.history[user]
        if len(past) < self.min_history:
            return False
        baseline = median(past)
        return records >= self.factor * max(baseline, 1)

    def _make_alert(self, user, event, bucket, records, size) -> dict:
        baseline = median(self.history[user]) if self.history[user] else 0
        return {
            "id": f"theft-{user}-{int(bucket.timestamp())}",
            "attack_type": "Data Exfiltration",
            "source_ip": event.get("source_ip"),
            "username": user,
            "risk_score": 85,
            "mitre": "T1567",
            "evidence": (f"{records} records in {int(self.window.total_seconds() // 60)} min "
                         f"vs usual ~{int(baseline)} per window; {size} bytes sent"),
            "action": "Review this account's recent data access and suspend it if unexpected.",
            "country": event.get("country"),
            "ai": None,
            "detected_at": bucket.isoformat(),
            "hits": 1,
        }
