#!/usr/bin/env python3
"""
wazuh_compare.py - compare SentinelAI against Wazuh on the same break-in.

Wazuh is the most widely used free security monitor. The AIT researchers ran
it over the very same logs we analyse and published every alert it produced,
so we can compare without installing or configuring anything - and without
anyone being able to say we crippled the competition.

    python3 eval/score.py            # first, produces eval/results/baseline.json
    python3 eval/wazuh_compare.py    # then, produces the comparison

The published alerts live outside this repo, next to the log data:

    ~/sentinelai-data/alert-data-set/alerts_csv/alerts_csv/russellmitchell_alerts.txt

Set AIT_ADS to point somewhere else if yours is elsewhere.
"""

import csv
import json
import os
from collections import Counter
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
RESULTS = os.path.join(HERE, "results", "baseline.json")

DEFAULT_ADS = os.path.expanduser("~/sentinelai-data/alert-data-set")
ADS_ROOT = os.environ.get("AIT_ADS", DEFAULT_ADS)
SCENARIO = "russellmitchell"

# The attack, from the AIT ground truth (gather/attacker_0/logs/attacks.log).
# Everything from the VPN connection to the end of the data theft.
ATTACK_START = datetime(2022, 1, 24, 3, 1, 0, tzinfo=timezone.utc)
ATTACK_END = datetime(2022, 1, 24, 13, 51, 0, tzinfo=timezone.utc)


def find_alert_file():
    """The zip unpacks into a nested folder, so look in a few likely places."""
    names = ["%s_alerts.txt" % SCENARIO]
    for dirpath, _dirs, filenames in os.walk(ADS_ROOT):
        for fn in filenames:
            if fn in names:
                return os.path.join(dirpath, fn)
    return None


def load_alerts(path):
    rows = []
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for row in csv.DictReader(f):
            raw = (row.get("time") or "").strip()
            try:
                ts = datetime.fromtimestamp(float(raw), tz=timezone.utc)
            except (TypeError, ValueError):
                continue
            rows.append({
                "ts": ts,
                "name": (row.get("name") or "").strip(),
                "ip": (row.get("ip") or "").strip(),
                "host": (row.get("host") or "").strip(),
                "short": (row.get("short") or "").strip(),
                "time_label": (row.get("time_label") or "").strip(),
            })
    rows.sort(key=lambda r: r["ts"])
    return rows


def source_of(name):
    head = name.split(":", 1)[0].strip()
    return head if head in ("Wazuh", "Suricata", "AMiner") else "other"


def bar(value, biggest, width=34):
    if biggest <= 0:
        return ""
    return "#" * max(1, int(round(width * value / float(biggest))))


def main():
    path = find_alert_file()
    if not path:
        print("ERROR: could not find %s_alerts.txt under %s" % (SCENARIO, ADS_ROOT))
        print("Unzip alerts_csv.zip first, or set AIT_ADS to the right folder.")
        return 1

    rows = load_alerts(path)
    if not rows:
        print("ERROR: no rows read from %s" % path)
        return 1

    span_days = max((rows[-1]["ts"] - rows[0]["ts"]).total_seconds() / 86400.0, 1.0)

    print("=" * 78)
    print("WAZUH, ON THE SAME LOGS")
    print("=" * 78)
    print("  file            %s" % os.path.basename(path))
    print("  alerts          %d" % len(rows))
    print("  covering        %s  ->  %s"
          % (rows[0]["ts"].strftime("%d %b %H:%M"), rows[-1]["ts"].strftime("%d %b %H:%M")))
    print("  that is         %.1f days" % span_days)

    by_source = Counter(source_of(r["name"]) for r in rows)
    print()
    print("  which tool raised them:")
    for src, n in by_source.most_common():
        print("    %-10s %8d  (%4.1f%%)" % (src, n, 100.0 * n / len(rows)))

    wazuh = [r for r in rows if source_of(r["name"]) == "Wazuh"]

    # --------------------------------------------------- noise vs real
    labels = Counter(r["time_label"] or "(none)" for r in wazuh)
    fp = labels.get("false_positive", 0)
    print()
    print("  of the %d Wazuh alerts, what the researchers labelled them:" % len(wazuh))
    biggest = max(labels.values()) if labels else 1
    for lab, n in labels.most_common(12):
        print("    %-24s %8d %s" % (lab, n, bar(n, biggest)))
    if wazuh:
        print()
        print("    labelled false_positive: %d of %d  (%.1f%%)"
              % (fp, len(wazuh), 100.0 * fp / len(wazuh)))

    # --------------------------------------------------- the loudest rules
    print()
    print("  the 10 things Wazuh said most often:")
    for name, n in Counter(r["name"] for r in wazuh).most_common(10):
        print("    %8d  %s" % (n, name[:62]))

    # --------------------------------------------------- the attack window
    during = [r for r in wazuh if ATTACK_START <= r["ts"] <= ATTACK_END]
    hours = (ATTACK_END - ATTACK_START).total_seconds() / 3600.0
    print()
    print("=" * 78)
    print("DURING THE BREAK-IN  (%s to %s, %.1f hours)"
          % (ATTACK_START.strftime("%d %b %H:%M"), ATTACK_END.strftime("%H:%M"), hours))
    print("=" * 78)
    print("  Wazuh alerts in that window    %d" % len(during))
    if during:
        print("  that is one alert every        %.1f seconds"
              % ((ATTACK_END - ATTACK_START).total_seconds() / len(during)))
        print()
        print("  what it was saying:")
        for name, n in Counter(r["name"] for r in during).most_common(8):
            print("    %8d  %s" % (n, name[:62]))

    # --------------------------------------------------- us
    ours = None
    if os.path.isfile(RESULTS):
        with open(RESULTS, "r", encoding="utf-8") as f:
            ours = json.load(f)
    if not ours:
        print()
        print("NOTE: eval/results/baseline.json not found - run eval/score.py first")
        print("      to fill in the SentinelAI side of the comparison.")
        return 0

    corr = ours.get("correlation", {})
    comb = ours.get("combined", {})
    our_alerts = corr.get("alerts", comb.get("alerts", 0))
    our_incidents = corr.get("incidents", 0)

    print()
    print("=" * 78)
    print("SIDE BY SIDE")
    print("=" * 78)
    print("  %-38s %12s %12s" % ("", "Wazuh", "SentinelAI"))
    print("  " + "-" * 64)
    print("  %-38s %12d %12d" % ("alerts over the whole capture", len(wazuh), our_alerts))
    print("  %-38s %12d %12d" % ("things to review (incidents)", len(wazuh), our_incidents))
    print("  %-38s %12.1f %12.1f"
          % ("per day", len(wazuh) / span_days, our_incidents / span_days))
    print("  %-38s %12d %12d" % ("alerts during the break-in", len(during), our_alerts))
    if comb:
        print("  %-38s %12s %12.3f"
              % ("precision", "n/a", comb.get("precision", 0)))
        print("  %-38s %12s %12.2f"
              % ("false alarms per day", "n/a", comb.get("noise_per_day", 0)))

    # The fair headline uses the break-in window only. Comparing Wazuh's whole
    # four-day output to one incident would flatter us: Wazuh was also watching
    # antivirus and package logs that we never read.
    if our_incidents and during:
        factor = len(during) / float(our_incidents)
        print()
        print("  THE FAIR COMPARISON - during the break-in itself:")
        print("    an analyst using Wazuh reads      %d alerts" % len(during))
        print("    an analyst using SentinelAI reads %d incident(s)" % our_incidents)
        print("    %.0f times fewer things to look at, for the same attack" % factor)
        print()
        print("  (Over the whole four days Wazuh raised %d alerts to our %d, but"
              % (len(wazuh), our_alerts))
        print("   that includes log sources we do not read, so the window above")
        print("   is the number to quote.)")

    # --------------------------------------------------- honesty
    print()
    print("=" * 78)
    print("WHAT THIS COMPARISON DOES NOT SAY  (put this in the report)")
    print("=" * 78)
    print("  1. Wazuh watches more kinds of log than we do. We read web, login")
    print("     and VPN logs; Wazuh also read antivirus, system and audit logs.")
    print("     Some of its extra alerts are about things we never look at.")
    print("  2. Wazuh was running its default rules, untuned. A tuned install")
    print("     would be quieter. We are comparing against out-of-the-box Wazuh,")
    print("     which is how most small organisations actually run it.")
    print("  3. This is one scenario from one dataset. It shows what our")
    print("     grouping does to alert volume, not that we are better overall.")
    print("  4. Wazuh is a mature product with agents, dashboards and years of")
    print("     rules behind it. We are comparing one narrow thing: how many")
    print("     separate items a human has to read for a single break-in.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())