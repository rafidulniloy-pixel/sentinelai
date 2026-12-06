"""
ai_fusion.py - Escalation-only fusion of rule and AI risk scores.

Rule: the AI may RAISE a rule-based risk score, never lower it.
The AI is only called for alerts that already fired (saves compute).

Assumptions to check against your code:
  * model_fn(features) returns (score 0-100, [driver names]).
    Wrap your existing ai_engine.py call to match this shape.
"""

from datetime import datetime
from typing import Callable, Dict, List, Sequence, Tuple

TIME_FMT = "%Y-%m-%d %H:%M:%S"


def fuse_scores(rule_score: int, ai_score: int) -> int:
    """Escalation only: never returns less than the rule score."""
    return max(int(rule_score), int(ai_score))


def build_features(alert: dict, window_events: Sequence[dict]) -> Dict[str, float]:
    """
    Turn the recent window into simple numbers for the model.
    window_events: list of event dicts (same schema as /ingest/stream).
    """
    ip = alert.get("source_ip")
    user = alert.get("username")

    same_ip = [e for e in window_events if e.get("source_ip") == ip]
    same_user = [e for e in window_events if e.get("username") == user]

    fails_ip = sum(1 for e in same_ip if e.get("status") == "fail")
    fails_user = sum(1 for e in same_user if e.get("status") == "fail")
    distinct_users = len({e.get("username") for e in same_ip})
    distinct_ports = len({e.get("port") for e in same_ip if e.get("port") is not None})
    countries = {e.get("country") for e in same_user if e.get("country")}

    night = 0
    for e in same_user:
        try:
            hour = datetime.strptime(e["event_time"], TIME_FMT).hour
        except (KeyError, ValueError):
            continue
        if 0 <= hour < 5 and e.get("status") == "success":
            night += 1

    return {
        "fail_count_ip": float(fails_ip),
        "fail_count_user": float(fails_user),
        "distinct_users_ip": float(distinct_users),
        "distinct_ports_ip": float(distinct_ports),
        "country_count_user": float(len(countries)),
        "night_logins_user": float(night),
        "rule_score": float(alert.get("risk_score", 0)),
    }


def score_alert(
    alert: dict,
    window_events: Sequence[dict],
    model_fn: Callable[[Dict[str, float]], Tuple[float, List[str]]],
) -> dict:
    """
    Add the AI opinion to one fired alert. Mutates and returns the alert.
    If the model fails, the rule score is kept unchanged.
    """
    rule_score = int(alert.get("risk_score", 0))
    alert["rule_score"] = rule_score
    try:
        features = build_features(alert, window_events)
        ai_score, drivers = model_fn(features)
        ai_score = max(0, min(100, int(round(ai_score))))
    except Exception:
        alert["ai"] = None
        return alert

    alert["risk_score"] = fuse_scores(rule_score, ai_score)
    alert["ai"] = ("AI drivers: " + ", ".join(drivers)) if drivers else None
    return alert
