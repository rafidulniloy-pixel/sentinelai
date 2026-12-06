#!/usr/bin/env python3
"""
metrics_eval.py - measures detection quality from a replay run. Reports only what was measured.

    python replay.py --dry-run --truth truth.json     # expected alerts
    # save the alerts the system produced (the list the Live page received) as alerts.json
    python metrics_eval.py --truth truth.json --alerts alerts.json
    python metrics_eval.py ... --ignore-time          # if alert detected_at is wall-clock, not event time

Definitions (use them word for word in the report):
  TP  expected scenario matched by >= 1 alert (same attack type, inside the scenario's time
      window +-1 min, and the same IP / account when the scenario names one)
  FN  expected scenario with no matching alert
  FP  alert that matches no expected scenario
  precision = TP/(TP+FP)   recall = TP/(TP+FN)
  false-positive rate = FP alerts per 1000 NORMAL events in the replay
  latency = detection_latency_ms stamped by pipeline.process_alert (request received -> alert ready)
One synthetic replay shows the system behaves as designed on that script. It is not proof of
real-world accuracy.
"""
import argparse
import json
import re
import statistics
import sys
from datetime import datetime, timedelta

SLACK = timedelta(minutes=1)


def norm(name):
    return re.sub(r"[^a-z0-9]+", "_", str(name or "").lower()).strip("_")


def parse(value):
    text = str(value).replace("Z", "+00:00").replace(" ", "T")
    dt = datetime.fromisoformat(text)
    return dt.replace(tzinfo=None) if dt.tzinfo is None else dt.astimezone().replace(tzinfo=None)


def matches(alert, t, ignore_time=False):
    if norm(alert.get("attack_type")) != norm(t["attack_type"]):
        return False
    if t.get("source_ip") and alert.get("source_ip") != t["source_ip"]:
        return False
    if t.get("username") and alert.get("username") != t["username"]:
        return False
    if ignore_time:
        return True
    try:
        when = parse(alert.get("detected_at"))
    except (ValueError, TypeError):
        return False
    return parse(t["start"]) - SLACK <= when <= parse(t["end"]) + SLACK


def evaluate(alerts, truth, normal_events, ignore_time=False):
    # keep only the latest version of each alert id (repeats are the same alert)
    latest = {}
    for i, a in enumerate(alerts):
        latest[a.get("id") or ("noid", i)] = a
    alerts = list(latest.values())

    used, per_type, tp, fn = set(), {}, 0, 0
    for t in truth:
        hit = [i for i, a in enumerate(alerts) if matches(a, t, ignore_time)]
        used.update(hit)
        row = per_type.setdefault(t["attack_type"], {"tp": 0, "fn": 0})
        if hit:
            tp += 1
            row["tp"] += 1
        else:
            fn += 1
            row["fn"] += 1
    false_alerts = [a for i, a in enumerate(alerts) if i not in used]
    fp = len(false_alerts)
    lat = sorted(a["detection_latency_ms"] for a in alerts
                 if isinstance(a.get("detection_latency_ms"), (int, float)))
    return {
        "expected": len(truth), "alerts": len(alerts), "tp": tp, "fn": fn, "fp": fp,
        "precision": round(tp / (tp + fp), 3) if tp + fp else None,
        "recall": round(tp / (tp + fn), 3) if tp + fn else None,
        "fp_per_1000_normal_events": round(1000 * fp / normal_events, 2) if normal_events else None,
        "latency_ms": {"n": len(lat),
                       "median": round(statistics.median(lat), 1) if lat else None,
                       "p95": round(lat[min(len(lat) - 1, int(0.95 * len(lat)))], 1) if lat else None,
                       "max": lat[-1] if lat else None},
        "per_attack": per_type,
        "false_alerts": [{k: a.get(k) for k in ("attack_type", "source_ip", "username", "detected_at")}
                         for a in false_alerts],
        "missed": [t["attack_type"] for t in truth if not any(matches(a, t, ignore_time) for a in alerts)],
    }


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--truth", required=True)
    ap.add_argument("--alerts", required=True)
    ap.add_argument("--ignore-time", action="store_true")
    a = ap.parse_args(argv)
    t = json.load(open(a.truth, encoding="utf-8"))
    alerts = json.load(open(a.alerts, encoding="utf-8"))
    if isinstance(alerts, dict):
        alerts = alerts.get("alerts", [])
    print(json.dumps(evaluate(alerts, t["truth"], t["normal_event_count"], a.ignore_time), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
