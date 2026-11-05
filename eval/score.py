#!/usr/bin/env python3
"""
score.py - run the detectors over the loaded events and measure how they did.

    python3 eval/ait_loader.py     # first, builds eval/events.jsonl
    python3 eval/score.py          # then, measures detectors against it

Detectors live in eval/detectors.py. This file only loads, scores and
reports, so adding a new rule means editing detectors.py and nothing else.

Two kinds of number are reported, and they disagree on purpose:

  EVENT LEVEL  - of the log lines we flagged, how many were really attack
                 lines (precision), and how many attack lines did we flag
                 (recall). Comparable with the research literature, but it
                 is dominated by whichever attack stage is noisiest.

  STAGE LEVEL  - of the attack stages AIT labelled, how many did we raise an
                 alert for, and how long after the stage began. A quiet stage
                 counts the same as a loud one here, so this is the honest
                 picture of coverage.

A detector that groups a 4000-request scan into ONE alert scores worse on
event-level recall than one that screams 4000 times, and better on every
measure that matters. Reporting both keeps us honest.
"""

import json
import os
from collections import defaultdict
from datetime import datetime

from correlate import build_identity_links, correlate
from detectors import ALL_DETECTORS, COMPARISON_DETECTORS, detect_web_scan

HERE = os.path.dirname(os.path.abspath(__file__))
EVENTS_FILE = os.path.join(HERE, "events.jsonl")
RESULTS_DIR = os.path.join(HERE, "results")


# ------------------------------------------------------------------ loading


def load_events():
    if not os.path.isfile(EVENTS_FILE):
        print("ERROR: %s not found." % EVENTS_FILE)
        print("Run  python3 eval/ait_loader.py  first.")
        return None
    events = []
    with open(EVENTS_FILE, "r", encoding="utf-8") as f:
        for raw in f:
            raw = raw.strip()
            if not raw:
                continue
            e = json.loads(raw)
            e["_ts"] = datetime.fromisoformat(e["ts"])
            events.append(e)
    events.sort(key=lambda e: e["_ts"])
    return events


# ------------------------------------------------------------------ scoring


def score(events, alerts):
    """Compare what the alerts flagged against the AIT ground truth."""
    flagged = set()
    for a in alerts:
        flagged.update(a["evidence"])

    tp = fp = 0
    for i in flagged:
        if events[i]["is_attack"]:
            tp += 1
        else:
            fp += 1
    total_attack = sum(1 for e in events if e["is_attack"])
    fn = total_attack - tp

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / total_attack if total_attack else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0

    # alert level: an alert is useful if it surfaced any real attack activity
    good_alerts = sum(1 for a in alerts if any(events[i]["is_attack"] for i in a["evidence"]))
    noise_alerts = len(alerts) - good_alerts

    span_days = 1.0
    if events:
        span = (events[-1]["_ts"] - events[0]["_ts"]).total_seconds()
        span_days = max(span / 86400.0, 1.0)

    return {
        "tp": tp, "fp": fp, "fn": fn,
        "precision": precision, "recall": recall, "f1": f1,
        "alerts": len(alerts),
        "good_alerts": good_alerts,
        "noise_alerts": noise_alerts,
        "noise_per_day": noise_alerts / span_days,
        "span_days": span_days,
    }


def stage_coverage(events, alerts):
    """For each AIT attack stage: did we alert, and how long did it take?"""
    flagged = {}
    for a in alerts:
        for i in a["evidence"]:
            if i not in flagged or a["ts"] < flagged[i]:
                flagged[i] = a["ts"]

    stages = defaultdict(lambda: {"total": 0, "caught": 0, "first": None, "alert": None})
    for i, e in enumerate(events):
        for lab in e.get("labels", []):
            s = stages[lab]
            s["total"] += 1
            if s["first"] is None or e["_ts"] < s["first"]:
                s["first"] = e["_ts"]
            if i in flagged:
                s["caught"] += 1
                at = flagged[i]
                if s["alert"] is None or at < s["alert"]:
                    s["alert"] = at
    return stages


# ------------------------------------------------------------------- output


def print_report(name, events, alerts, full=False):
    s = score(events, alerts)
    print()
    print("=" * 78)
    print("DETECTOR: %s" % name)
    print("=" * 78)
    print("  alerts raised        %d   (%d surfaced real attack activity, %d noise)"
          % (s["alerts"], s["good_alerts"], s["noise_alerts"]))
    print("  false alarms / day   %.2f" % s["noise_per_day"])
    print()
    print("  event level")
    print("    attack events found  %d" % s["tp"])
    print("    false positives      %d" % s["fp"])
    print("    precision            %.3f" % s["precision"])
    if full:
        print("    missed               %d" % s["fn"])
        print("    recall               %.3f" % s["recall"])
        print("    F1                   %.3f" % s["f1"])
    else:
        print("    (recall and F1 are reported for the combined system only -")
        print("     a single-purpose detector is not meant to catch every stage)")

    stages = stage_coverage(events, alerts)
    if stages:
        print()
        print("  stage level")
        print("    %-26s %8s %8s %10s" % ("stage", "events", "caught", "latency"))
        for lab in sorted(stages, key=lambda k: -stages[k]["total"]):
            st = stages[lab]
            if st["alert"] and st["first"]:
                secs = (st["alert"] - st["first"]).total_seconds()
                # negative means we were already alerting when the stage began
                lat = "already" if secs < 0 else "%.0fs" % secs
            else:
                lat = "MISSED"
            print("    %-26s %8d %8d %10s" % (lab, st["total"], st["caught"], lat))
    return s


def print_alerts(events, alerts, limit=25):
    """Everything an analyst would actually see, in order."""
    print()
    print("=" * 78)
    print("THE ANALYST'S INBOX  (%d alerts, oldest first)" % len(alerts))
    print("=" * 78)
    ordered = sorted(alerts, key=lambda x: x["ts"])

    # always show the real ones, however long the list gets
    shown = 0
    for a in ordered:
        real = any(events[i]["is_attack"] for i in a["evidence"])
        if not real and shown >= limit:
            continue
        mark = "REAL " if real else "noise"
        print("  [%s] %s  %-26s %s"
              % (mark, a["ts"].strftime("%d %b %H:%M:%S"), a["detector"],
                 a["reason"][:88]))
        print("          evidence: %d events" % a["hits"])
        shown += 1
    hidden = len(ordered) - shown
    if hidden > 0:
        print()
        print("  ... and %d more noise alerts not shown." % hidden)
        print("  (that number is the point: it is what an analyst would wade through)")

def print_incidents(events, incidents, alerts):
    """The headline result: how many things an analyst must actually look at."""
    print()
    print("=" * 78)
    print("INCIDENTS  (what correlation turned the alerts into)")
    print("=" * 78)
    print("  %d alerts  ->  %d incident(s)" % (len(alerts), len(incidents)))
    if alerts and incidents:
        print("  triage items reduced by %.0f%%"
              % (100.0 * (len(alerts) - len(incidents)) / len(alerts)))

    for inc in incidents:
        real = any(events[i]["is_attack"]
                   for a in inc["alerts"] for i in a["evidence"])
        print()
        print("  INCIDENT #%d  [%s]  %s" % (inc["id"], "REAL" if real else "noise",
                                            inc["title"]))
        print("    risk          %d / 100  (%s)" % (inc["risk"], inc["level"]))
        print("    why           %s" % inc["risk_explanation"])
        print("    when          %s -> %s   (%.0f minutes)"
              % (inc["first_seen"].strftime("%d %b %H:%M:%S"),
                 inc["last_seen"].strftime("%H:%M:%S"),
                 inc["duration_seconds"] / 60.0))
        if inc["ips"]:
            print("    addresses     %s" % ", ".join(inc["ips"][:6]))
        if inc["users"]:
            print("    users         %s" % ", ".join(inc["users"][:6]))
        if inc["hosts"]:
            print("    machines      %s" % ", ".join(inc["hosts"][:6]))
        print("    evidence      %d log lines" % inc["evidence_count"])
        print("    timeline:")
        for t in inc["timeline"]:
            print("      %s  %-26s %s"
                  % (t["ts"].strftime("%H:%M:%S"), t["detector"], t["reason"][:70]))


def print_identity_links(events):
    """Show which addresses and names were found to be the same actor."""
    print()
    print("=" * 78)
    print("IDENTITY RESOLUTION  (addresses and names found to be one actor)")
    print("=" * 78)
    seen = set()
    shown = 0
    for group in build_identity_links(events):
        key = tuple(sorted(group))
        if key in seen or len(group) < 2:
            continue
        seen.add(key)
        shown += 1
        if shown <= 12:
            print("  %s" % " = ".join(sorted(group)))
    if shown == 0:
        print("  none found - no VPN address hand-outs were seen in the logs.")
        print("  Alerts can then only be joined by machine and username.")
    elif shown > 12:
        print("  ... and %d more" % (shown - 12))

def stage_summary(events, alerts):
    stages = stage_coverage(events, alerts)
    caught = sum(1 for s in stages.values() if s["caught"] > 0)
    return caught, len(stages)


def sweep(events, thresholds):
    """Show how the web-scan threshold trades precision against noise."""
    print()
    print("=" * 78)
    print("THRESHOLD SWEEP - web_scan (60s window)")
    print("=" * 78)
    print("  %9s %8s %10s %9s %7s %12s"
          % ("threshold", "alerts", "precision", "recall", "F1", "noise/day"))
    best = None
    for t in thresholds:
        alerts = detect_web_scan(events, threshold=t)
        s = score(events, alerts)
        print("  %9d %8d %10.3f %9.3f %7.3f %12.2f"
              % (t, s["alerts"], s["precision"], s["recall"], s["f1"], s["noise_per_day"]))
        if best is None or s["f1"] > best[1]["f1"]:
            best = (t, s)
    if best:
        print()
        print("  best F1 at threshold %d  (F1 %.3f)" % (best[0], best[1]["f1"]))
    return best


# --------------------------------------------------------------------- main


def main():
    events = load_events()
    if events is None:
        return 1

    n_attack = sum(1 for e in events if e["is_attack"])
    print("=" * 78)
    print("DATA")
    print("=" * 78)
    print("  events        %d" % len(events))
    print("  attack        %d" % n_attack)
    print("  normal        %d" % (len(events) - n_attack))
    if events:
        print("  time range    %s  ->  %s" % (events[0]["_ts"], events[-1]["_ts"]))

    # ---- the honest starting point -------------------------------------
    login_failed = sum(1 for e in events if e.get("event_type") == "login_failed")
    print()
    print("=" * 78)
    print("BASELINE: the original login-based detectors")
    print("=" * 78)
    print("  failed-login events in this dataset:  %d" % login_failed)
    if login_failed == 0:
        print("  Brute force, credential stuffing and login-after-failure all")
        print("  require failed logins. With none present they cannot fire.")
        print("  recall 0.000 - this is the finding that motivates the work below.")

    # ---- every detector -------------------------------------------------
    results = {}
    combined = []
    for name, fn in ALL_DETECTORS:
        alerts = fn(events)
        results[name] = print_report(name, events, alerts)
        combined.extend(alerts)

    results["combined"] = print_report("ALL DETECTORS COMBINED", events, combined,
                                       full=True)

    caught, total_stages = stage_summary(events, combined)
    print()
    print("  stage coverage       %d of %d attack stages detected"
          % (caught, total_stages))

    print_alerts(events, combined)


    # ---- correlation: the headline feature -----------------------------
    print_identity_links(events)
    incidents = correlate(combined, events)
    print_incidents(events, incidents, combined)
    results["correlation"] = {
        "alerts": len(combined),
        "incidents": len(incidents),
        "reduction_percent": (100.0 * (len(combined) - len(incidents)) / len(combined))
                             if combined else 0.0,
    }

    # ---- rules we rejected, measured rather than argued about -----------
    print()
    print("=" * 78)
    print("REJECTED RULES  (measured, not shipped)")
    print("=" * 78)
    for name, fn in COMPARISON_DETECTORS:
        alerts = fn(events)
        s = score(events, alerts)
        results["rejected:" + name] = s
        print("  %-28s %5d alerts  %5d noise  %7.2f false alarms/day  precision %.3f"
              % (name, s["alerts"], s["noise_alerts"], s["noise_per_day"], s["precision"]))

    sweep(events, [5, 10, 20, 30, 50, 75, 100])

    # ---- save -----------------------------------------------------------
    if not os.path.isdir(RESULTS_DIR):
        os.makedirs(RESULTS_DIR)
    out = os.path.join(RESULTS_DIR, "baseline.json")
    with open(out, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)
    print()
    print("wrote %s" % out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())