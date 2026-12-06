"""
incidents.py - Group related alerts into one incident.

Two alerts join the same incident only when they share a captured identifier
(source IP or username) AND the new alert arrives within INCIDENT_WINDOW of the
incident's last activity. Closeness in time alone never links alerts.

Changes from the first version (same class names and call pattern):
  * Incident score now uses all three inputs named in the plan: number of
    signals (distinct attack types), confidence, and resource sensitivity.
      bonus = 5 per extra attack type, scaled by (0.5 + 0.5*confidence)
      score = max(top, round((top + bonus) * sensitivity))      sensitivity 1.0 or 1.2
    so it is never below the worst alert (same escalation-only spirit) and never below
    the old "top + 5 per extra type" by more than the confidence trim.
    A plain account with a single signal scores exactly as before.
  * Repeats of the same alert id REPLACE their entry (they no longer pile up as
    duplicates in the timeline), and always stay in the incident they started in.
  * to_dict() / get() / list() for the API and the future Incident page.
  * expire() is unchanged.
"""

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Set, Tuple

INCIDENT_WINDOW = timedelta(minutes=30)
EXTRA_TYPE_BONUS = 5     # added per extra distinct attack type
MAX_SCORE = 100
SENSITIVE_WORDS = ("admin", "root", "finance", "ceo", "hr", "dba", "svc", "service", "payroll")
SENSITIVE_BOOST = 1.2    # design choice: confirm with the team


def sensitivity_of(alert: dict) -> float:
    """1.0 normal, 1.2 for privileged-looking accounts. alert['sensitivity'] (1.0-1.5) overrides."""
    explicit = alert.get("sensitivity")
    if isinstance(explicit, (int, float)) and not isinstance(explicit, bool):
        return max(1.0, min(1.5, float(explicit)))
    tokens = [t for t in re.split(r"[^a-z0-9]+", str(alert.get("username") or "").lower()) if t]
    for tok in tokens:
        for word in SENSITIVE_WORDS:
            if tok == word or (len(word) >= 4 and tok.startswith(word)):
                return SENSITIVE_BOOST
    return 1.0


def confidence_of(alert: dict) -> float:
    c = alert.get("confidence")
    if isinstance(c, (int, float)) and not isinstance(c, bool):
        return max(0.0, min(1.0, float(c)))
    return max(0.5, min(1.0, float(alert.get("risk_score", 0)) / 100.0))


@dataclass
class Incident:
    incident_id: int
    identifiers: Set[Tuple[str, str]] = field(default_factory=set)
    alerts: List[dict] = field(default_factory=list)
    attack_types: Set[str] = field(default_factory=set)
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    risk_score: int = 0

    def timeline(self) -> List[dict]:
        """Alerts in time order, for the evidence trail."""
        return sorted(self.alerts, key=lambda a: a["detected_at"])

    def to_dict(self) -> dict:
        return {
            "incident_id": self.incident_id,
            "risk_score": self.risk_score,
            "alert_count": len(self.alerts),
            "correlated": len(self.alerts) >= 2,
            "attack_types": sorted(self.attack_types),
            "identifiers": sorted(f"{k}:{v}" for k, v in self.identifiers),
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "timeline": [
                {"id": a.get("id"), "attack_type": a.get("attack_type"), "source_ip": a.get("source_ip"),
                 "username": a.get("username"), "risk_score": a.get("risk_score"),
                 "detected_at": a.get("detected_at"), "hits": a.get("hits", 1),
                 "title_bn": a.get("title_bn"), "demo": bool(a.get("demo"))}
                for a in self.timeline()
            ],
        }


class IncidentTracker:
    def __init__(self, window: timedelta = INCIDENT_WINDOW):
        self.window = window
        self.incidents: Dict[int, Incident] = {}
        self._by_alert: Dict[str, int] = {}     # alert id -> incident id
        self._next_id = 1

    @staticmethod
    def _identifiers(alert: dict) -> Set[Tuple[str, str]]:
        ids = set()
        if alert.get("source_ip"):
            ids.add(("ip", alert["source_ip"]))
        if alert.get("username") and alert["username"] != "-":
            ids.add(("user", alert["username"]))
        return ids

    @staticmethod
    def _when(alert: dict) -> datetime:
        return datetime.fromisoformat(alert["detected_at"])

    def add(self, alert: dict) -> Incident:
        """Attach an alert (new or a repeat) to its incident, or start a new one."""
        ids = self._identifiers(alert)
        when = self._when(alert)
        aid = alert.get("id")

        match = self.incidents.get(self._by_alert.get(aid)) if aid is not None else None
        if match is None:
            match = self._find(ids, when)
        if match is None:
            match = Incident(incident_id=self._next_id, first_seen=when, last_seen=when)
            self.incidents[self._next_id] = match
            self._next_id += 1

        match.identifiers |= ids
        replaced = False
        if aid is not None:
            for i, old in enumerate(match.alerts):
                if old.get("id") == aid:
                    match.alerts[i] = alert
                    replaced = True
                    break
        if not replaced:
            match.alerts.append(alert)
        if aid is not None:
            self._by_alert[aid] = match.incident_id
        match.attack_types.add(alert.get("attack_type", "Unknown"))
        match.first_seen = min(match.first_seen, when)
        match.last_seen = max(match.last_seen, when)
        match.risk_score = self._score(match)
        alert["incident_id"] = match.incident_id
        return match

    def _find(self, ids: Set[Tuple[str, str]], when: datetime) -> Optional[Incident]:
        best = None
        for inc in self.incidents.values():
            if not (inc.identifiers & ids):
                continue
            if abs(when - inc.last_seen) > self.window:
                continue
            # Prefer the most recently active incident.
            if best is None or inc.last_seen > best.last_seen:
                best = inc
        return best

    @staticmethod
    def _score(inc: Incident) -> int:
        """Worst alert + bonus per extra attack type, scaled by confidence and sensitivity."""
        if not inc.alerts:
            return 0
        top = max(a.get("risk_score", 0) for a in inc.alerts)
        extra = max(0, len(inc.attack_types) - 1) * EXTRA_TYPE_BONUS
        conf = sum(confidence_of(a) for a in inc.alerts) / len(inc.alerts)
        sens = max(sensitivity_of(a) for a in inc.alerts)
        bonus = extra * (0.5 + 0.5 * conf)          # low-confidence signals add less
        raw = (top + bonus) * sens
        return int(min(MAX_SCORE, max(top, round(raw))))

    def expire(self, now: datetime) -> int:
        """Drop incidents that have been quiet longer than the window."""
        old = [i for i, inc in self.incidents.items()
               if now - inc.last_seen > self.window]
        for i in old:
            for a in self.incidents[i].alerts:
                self._by_alert.pop(a.get("id"), None)
            del self.incidents[i]
        return len(old)

    # -- reads for the API ------------------------------------------------------
    def get(self, incident_id: int) -> Optional[dict]:
        inc = self.incidents.get(incident_id)
        return inc.to_dict() if inc else None

    def list(self, min_alerts: int = 1) -> List[dict]:
        rows = [i.to_dict() for i in self.incidents.values() if len(i.alerts) >= min_alerts]
        return sorted(rows, key=lambda r: (-r["risk_score"], r["first_seen"] or ""))

    def reset(self) -> None:
        self.incidents.clear()
        self._by_alert.clear()
        self._next_id = 1
