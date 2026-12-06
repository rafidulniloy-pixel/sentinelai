"""
replay.py - Send demo events into the live engine (POST /ingest/stream).

Builds one labelled demo timeline with normal traffic and one scenario for
each detector (the 7 rules plus data theft), then plays it into the backend in
time order.

Usage:
    python replay.py                       # play at 90x speed
    python replay.py --speed 1             # real-time pace
    python replay.py --reset               # clear the window first
    python replay.py --url http://localhost:8000 --batch 10
    python replay.py --key MYSECRET        # or set INGEST_API_KEY (needed once ingest_guard is on)
    python replay.py --dry-run --truth truth.json   # write expected alerts, send nothing

Changes from the first version: sends the X-Ingest-Key header, waits and retries on
429, explains 401/413/503, marks every event "demo": true / "source": "replay"
(use --no-demo-flag if the engine rejects unknown fields), adds a data-theft
scenario, and can write a truth file for metrics_eval.py.
"""

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta

DEFAULT_URL = "http://localhost:8000"
BASE_TIME = datetime(2026, 10, 26, 10, 0, 0)
LABEL_DEMO = True

# scenario tag -> (attack type name as shown on the Live page, identifiers the alert must match)
SCENARIOS = {
    "brute_force": ("Brute Force", ("source_ip", "username")),
    "credential_stuffing": ("Credential Stuffing", ("source_ip",)),
    "password_spraying": ("Password Spraying", ("source_ip",)),
    "port_scan": ("Port Scanning", ("source_ip",)),
    "suspicious_failed": ("Suspicious Failed Logins", ("username",)),
    "impossible_travel": ("Impossible Travel", ("username",)),
    "off_hours": ("Off-Hours Login", ("username",)),
    "data_theft": ("Data Exfiltration", ("username",)),
}


def ev(t, ip, user, etype, status, country="BD", port=None, sig=None, records=None, bytes_out=None):
    """One event in the documented ingest schema."""
    e = {
        "event_time": t.strftime("%Y-%m-%d %H:%M:%S"),
        "source_ip": ip,
        "username": user,
        "event_type": etype,
        "status": status,
        "port": port,
        "country": country,
        "password_sig": sig,
    }
    if records is not None:
        e["records"] = records
    if bytes_out is not None:
        e["bytes_out"] = bytes_out
    if LABEL_DEMO:
        e["demo"] = True
        e["source"] = "replay"
    return e


def build_timeline():
    """Return demo events sorted by time, tagged with a scenario name."""
    t = BASE_TIME
    rows = []  # (scenario, event)

    # 1. Normal traffic: successful logins from different users, spread out.
    for i in range(20):
        rows.append(("normal", ev(
            t + timedelta(seconds=i * 60), f"10.0.0.{i + 10}",
            f"staff{i:02d}", "login", "success", sig="p0")))

    # 2. Brute force: 6 failures in ~50 s, one IP, one account.
    for i in range(6):
        rows.append(("brute_force", ev(
            t + timedelta(minutes=2, seconds=i * 10), "45.148.10.92",
            "admin", "login", "fail", country="NL", sig="p1")))

    # 3. Credential stuffing: many usernames, different passwords, ~10 min.
    for i in range(6):
        rows.append(("credential_stuffing", ev(
            t + timedelta(minutes=5, seconds=i * 20), "91.240.10.5",
            f"user{i}", "login", "fail", country="RU", sig=f"sig{i}")))

    # 4. Password spraying: many usernames, same password.
    for i in range(6):
        rows.append(("password_spraying", ev(
            t + timedelta(minutes=10, seconds=i * 15), "185.220.1.7",
            f"emp{i}", "login", "fail", country="DE", sig="Spring2026")))

    # 5. Port scan: one IP touches many ports quickly.
    for i in range(12):
        rows.append(("port_scan", ev(
            t + timedelta(minutes=15, seconds=i * 5), "203.0.113.50",
            "-", "connection", "fail", country="CN", port=20 + i)))

    # 6. Suspicious failed logins: few failures, slow, one account.
    for i, minutes in enumerate([20, 23, 26]):
        rows.append(("suspicious_failed", ev(
            t + timedelta(minutes=minutes), "198.51.100.23",
            "finance_user", "login", "fail", country="BD", sig="p2")))

    # 7. Impossible travel: same account, two countries 20 minutes apart.
    rows.append(("impossible_travel", ev(
        t + timedelta(hours=1), "66.249.1.1", "ceo_office",
        "login", "success", country="US", sig="p3")))
    rows.append(("impossible_travel", ev(
        t + timedelta(hours=1, minutes=20), "103.4.5.6", "ceo_office",
        "login", "success", country="BD", sig="p3")))

    # 8. Off-hours login: successful login at 02:10 the next day.
    rows.append(("off_hours", ev(
        BASE_TIME + timedelta(days=1, hours=-7, minutes=-50),
        "10.0.0.99", "night_user", "login", "success", sig="p0")))

    # 9. Data theft: analyst01 normally pulls ~50 records per 10 minutes (5 windows of
    #    history), then 3000 records inside one window. Needs records/bytes_out in the logs.
    for k, recs in enumerate([48, 55, 41, 62, 50]):
        rows.append(("normal", ev(
            t + timedelta(minutes=30 + k * 10, seconds=30), "10.0.0.77", "analyst01",
            "file", "success", records=recs, bytes_out=recs * 2048, sig="p4")))
    for k in range(3):
        rows.append(("data_theft", ev(
            t + timedelta(minutes=80, seconds=20 + k * 60), "10.0.0.77", "analyst01",
            "file", "success", records=1000, bytes_out=1000 * 2048, sig="p4")))

    rows.sort(key=lambda r: r[1]["event_time"])
    return rows


def expected_alerts(rows):
    """Truth list for metrics_eval.py: one entry per attack scenario."""
    out = []
    for tag, (attack, keys) in SCENARIOS.items():
        evs = [e for s, e in rows if s == tag]
        if not evs:
            continue
        first = evs[0]
        out.append({
            "scenario": tag,
            "attack_type": attack,
            "source_ip": first["source_ip"] if "source_ip" in keys else None,
            "username": first["username"] if "username" in keys else None,
            "start": min(e["event_time"] for e in evs),
            "end": max(e["event_time"] for e in evs),
        })
    return out


def post_json(url, payload, key=None, timeout=10):
    data = json.dumps(payload).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if key:
        headers["X-Ingest-Key"] = key
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8") or "{}")


def post_with_retry(url, payload, key):
    """POST, waiting and retrying on 429; turn other HTTP errors into clear messages."""
    for attempt in range(6):
        try:
            return post_json(url, payload, key)
        except urllib.error.HTTPError as e:
            body = e.read().decode("utf-8", "replace")[:200]
            if e.code == 429 and attempt < 5:
                wait = float(e.headers.get("Retry-After", "1"))
                print(f"  rate limited, waiting {wait:g}s")
                time.sleep(wait)
                continue
            hints = {401: "wrong or missing key: use --key or set INGEST_API_KEY",
                     503: "the server has no INGEST_API_KEY set",
                     413: "batch too large: lower --batch (max 500)"}
            sys.exit(f"HTTP {e.code} from {url}: {hints.get(e.code, body)}")
    sys.exit("gave up after repeated 429 responses")


def parse_time(s):
    return datetime.strptime(s, "%Y-%m-%d %H:%M:%S")


def main(argv=None):
    global LABEL_DEMO
    p = argparse.ArgumentParser(description="Replay demo events into SentinelAI.")
    p.add_argument("--url", default=DEFAULT_URL, help="Backend base URL")
    p.add_argument("--key", default=os.environ.get("INGEST_API_KEY", ""), help="ingest key (X-Ingest-Key)")
    p.add_argument("--speed", type=float, default=90.0, help="Playback speed multiplier (1 = real time)")
    p.add_argument("--batch", type=int, default=10, help="Events per POST request")
    p.add_argument("--reset", action="store_true", help="Call /ingest/reset before sending")
    p.add_argument("--no-demo-flag", action="store_true", help="do not add demo/source fields to events")
    p.add_argument("--truth", help="write the expected alerts to this JSON file (for metrics_eval.py)")
    p.add_argument("--dry-run", action="store_true", help="build and print the plan, send nothing")
    args = p.parse_args(argv)

    if args.speed <= 0:
        sys.exit("--speed must be greater than 0")
    if not 1 <= args.batch <= 500:
        sys.exit("--batch must be 1..500")
    LABEL_DEMO = not args.no_demo_flag

    timeline = build_timeline()
    truth = expected_alerts(timeline)
    normal = sum(1 for s, _ in timeline if s == "normal")
    print(f"Demo timeline: {len(timeline)} events ({normal} normal), labelled DEMO")
    for t in truth:
        print(f"  expect: {t['attack_type']:<26} {t['start']}")
    if args.truth:
        with open(args.truth, "w", encoding="utf-8") as f:
            json.dump({"truth": truth, "normal_event_count": normal, "total_events": len(timeline)}, f, indent=2)
        print(f"truth written to {args.truth}")
    if args.dry_run:
        return 0

    if args.reset:
        try:
            print("Reset:", post_with_retry(args.url + "/ingest/reset", {}, args.key))
        except urllib.error.URLError as e:
            sys.exit(f"Reset failed, is the backend running? {e}")

    sent = alerts_total = 0
    prev_time = None

    for start in range(0, len(timeline), args.batch):
        chunk = timeline[start:start + args.batch]
        first_time = parse_time(chunk[0][1]["event_time"])

        # Pause for the real gap since the previous batch, scaled by speed.
        if prev_time is not None:
            gap = (first_time - prev_time).total_seconds()
            if gap > 0:
                time.sleep(min(gap / args.speed, 5.0))
        prev_time = parse_time(chunk[-1][1]["event_time"])

        events = [e for _, e in chunk]
        try:
            result = post_with_retry(args.url + "/ingest/stream", {"events": events}, args.key)
        except urllib.error.URLError as e:
            sys.exit(f"Send failed at event {start}: {e}")

        sent += len(events)
        alerts_total += result.get("alerts", 0)
        rej = result.get("rejected")
        scenarios = sorted({s for s, _ in chunk})
        print(f"sent {sent:3d}/{len(timeline)}  "
              f"alerts in batch: {result.get('alerts', 0)}  "
              + (f"rejected: {len(rej)}  " if rej else "")
              + f"scenarios: {', '.join(scenarios)}")

    print(f"\nDone. Sent {sent} events, backend reported {alerts_total} alerts.")
    print(f"Expected: one alert per attack scenario ({len(truth)} attacks). "
          "Compare the count and types on the Live page.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
