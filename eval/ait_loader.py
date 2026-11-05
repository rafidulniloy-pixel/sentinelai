#!/usr/bin/env python3
"""
ait_loader.py - turn AIT log files into SentinelAI events with ground truth.

Reads apache, auth and openvpn logs from the AIT dataset and produces one
time-ordered stream of events. Every event carries the AIT ground-truth
labels for the line it came from, so detectors can be scored against real
labelled attack data.

Run it to build eval/events.jsonl:

    python3 eval/ait_loader.py

The dataset lives OUTSIDE this repo. Set AIT_ROOT if yours is elsewhere:

    AIT_ROOT=/path/to/data python3 eval/ait_loader.py

If any lines cannot be parsed, the run prints samples of them at the end so
the parser can be fixed rather than silently losing evidence.
"""

import glob
import json
import os
import re
from datetime import datetime

# ------------------------------------------------------------------ config

AIT_ROOT = os.environ.get("AIT_ROOT", os.path.expanduser("~/sentinelai-data"))
GATHER = os.path.join(AIT_ROOT, "gather")
LABELS = os.path.join(AIT_ROOT, "labels")

# auth.log uses syslog format, which carries no year.
# The russellmitchell capture runs 21-25 January 2022.
YEAR = 2022

OUT_DIR = os.path.dirname(os.path.abspath(__file__))
OUT_FILE = os.path.join(OUT_DIR, "events.jsonl")

MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}

# unparsed lines are collected here so we can see what we are missing
MISSED = {}
MISSED_MAX = 3


def note_missed(relative_path, line):
    bucket = MISSED.setdefault(relative_path, [])
    if len(bucket) < MISSED_MAX:
        bucket.append(line[:170])


# ------------------------------------------------------------------ labels


def load_labels(relative_path):
    """
    Return {line_number: [label, ...]} for one log file.

    AIT stores labels in labels/<same path as gather>. Each line is one JSON
    object with a 1-based "line" number. Lines not listed are normal traffic.
    """
    path = os.path.join(LABELS, relative_path)
    out = {}
    if not os.path.isfile(path):
        return out
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for raw in f:
            raw = raw.strip()
            if not raw:
                continue
            try:
                entry = json.loads(raw)
            except ValueError:
                continue
            n = entry.get("line")
            if isinstance(n, int):
                out[n] = entry.get("labels", [])
    return out


# ------------------------------------------------------------------ apache

APACHE_RE = re.compile(
    r'^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+)[^"]*" (\d{3}) (\S+)(?: "([^"]*)" "([^"]*)")?'
)
APACHE_LOOSE = re.compile(r'^(\S+).*?\[(\d{2}/\w{3}/\d{4}:\d{2}:\d{2}:\d{2})')
STATUS_RE = re.compile(r'"\s+(\d{3})\s')
REQ_RE = re.compile(r'"([A-Z]{3,10}) (\S+)')


def parse_apache(line):
    """172.19.131.174 - - [24/Jan/2022:03:57:01 +0000] "GET /x HTTP/1.1" 404 360 "-" "nmap" """
    m = APACHE_RE.match(line)
    if m:
        ip, stamp, method, path, status, _size, _ref, agent = m.groups()
        try:
            ts = datetime.strptime(stamp.split()[0], "%d/%b/%Y:%H:%M:%S")
        except ValueError:
            return None
        return {
            "source": "apache",
            "ts": ts,
            "src_ip": ip,
            "username": None,
            "event_type": "http_request",
            "method": method,
            "path": path,
            "status": int(status),
            "user_agent": agent or "",
        }

    # Fallback: odd request lines (proxy logs, malformed requests). Keep the
    # event - the IP and timestamp are what the detectors need most.
    m = APACHE_LOOSE.match(line)
    if not m:
        return None
    ip, stamp = m.groups()
    try:
        ts = datetime.strptime(stamp, "%d/%b/%Y:%H:%M:%S")
    except ValueError:
        return None
    status = STATUS_RE.search(line)
    req = REQ_RE.search(line)
    return {
        "source": "apache",
        "ts": ts,
        "src_ip": ip,
        "username": None,
        "event_type": "http_request",
        "method": req.group(1) if req else "?",
        "path": req.group(2) if req else "?",
        "status": int(status.group(1)) if status else 0,
        "user_agent": "",
    }


# -------------------------------------------------------------------- auth

SYSLOG_RE = re.compile(r"^(\w{3})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+(\S+)\s+(.*)$")


def parse_auth(line):
    """Jan 24 04:37:40 intranet-server su[27950]: Successful su for jhall by www-data"""
    m = SYSLOG_RE.match(line)
    if not m:
        return None
    mon, day, hh, mm, ss, _host, rest = m.groups()
    if mon not in MONTHS:
        return None
    try:
        ts = datetime(YEAR, MONTHS[mon], int(day), int(hh), int(mm), int(ss))
    except ValueError:
        return None

    event_type = "auth_other"
    username = None
    from_user = None

    if "Successful su for" in rest:
        event_type = "su_success"
        m2 = re.search(r"Successful su for (\S+) by (\S+)", rest)
        if m2:
            username, from_user = m2.group(1), m2.group(2)
    elif "FAILED su for" in rest:
        event_type = "su_failed"
        m2 = re.search(r"FAILED su for (\S+) by (\S+)", rest)
        if m2:
            username, from_user = m2.group(1), m2.group(2)
    elif rest.startswith("sudo:") and "COMMAND=" in rest:
        event_type = "sudo_command"
        m2 = re.search(r"sudo:\s+(\S+)\s*:", rest)
        if m2:
            username = m2.group(1)
    elif "Failed password" in rest:
        event_type = "login_failed"
        m2 = re.search(r"for (?:invalid user )?(\S+) from (\S+)", rest)
        if m2:
            username = m2.group(1)
    elif "Accepted password" in rest or "Accepted publickey" in rest:
        event_type = "login_success"
        m2 = re.search(r"for (\S+) from (\S+)", rest)
        if m2:
            username = m2.group(1)
    elif "session opened for user" in rest:
        event_type = "session_opened"
        m2 = re.search(r"session opened for user (\S+)", rest)
        if m2:
            username = m2.group(1)

    src_ip = None
    m3 = re.search(r"from (\d+\.\d+\.\d+\.\d+)", rest)
    if m3:
        src_ip = m3.group(1)

    return {
        "source": "auth",
        "ts": ts,
        "src_ip": src_ip,
        "username": username,
        "from_user": from_user,
        "event_type": event_type,
        "program": rest.split(":")[0][:40],
    }


# --------------------------------------------------------------------- vpn

VPN_HEAD = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+(.*)$")
VPN_PEER = re.compile(r"^(?:([^\s/]+)/)?(\d+\.\d+\.\d+\.\d+):(\d+)\s+(.*)$")
VPN_USER_BRACKET = re.compile(r"\[([A-Za-z][\w.\-]*)\]")


def parse_vpn(line):
    """
    OpenVPN writes several shapes after the timestamp:
        192.168.230.122:53581 TLS: Initial packet from ...
        jhall/192.168.230.122:53581 SIGTERM[soft,remote-exit] received
        192.168.230.122:53581 [jhall] Peer Connection Initiated with ...
        MULTI: multi_create_instance called      (server message, no peer)
    Keep every line that has a timestamp. Losing lines loses evidence.
    """
    m = VPN_HEAD.match(line)
    if not m:
        return None
    stamp, rest = m.groups()
    try:
        ts = datetime.strptime(stamp, "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None

    username = None
    src_ip = None
    peer = VPN_PEER.match(rest)
    if peer:
        username, src_ip, _port, message = peer.groups()
    else:
        message = rest

    # "192.168.230.122:53581 [jhall] Peer Connection Initiated ..." names the
    # authenticated user in brackets. Only trust brackets on that line, or a
    # version banner like "[LZO]" would look like a username.
    if not username and "Peer Connection Initiated" in message:
        b = VPN_USER_BRACKET.search(message)
        if b and not b.group(1).startswith("AF_INET"):
            username = b.group(1)

    event_type = "vpn_activity"
    if "Initial packet" in message:
        event_type = "vpn_connect"
    elif "Peer Connection Initiated" in message:
        event_type = "vpn_established"
    elif "VERIFY OK" in message:
        event_type = "vpn_verify"
    elif "SIGTERM" in message or "client-instance exiting" in message:
        event_type = "vpn_disconnect"

    return {
        "source": "vpn",
        "ts": ts,
        "src_ip": src_ip,
        "username": username,
        "event_type": event_type,
        "message": message[:120],
    }


# ------------------------------------------------------------------ reading


def read_log(relative_path, parser):
    """Parse one log file and attach its ground-truth labels."""
    full = os.path.join(GATHER, relative_path)
    labels = load_labels(relative_path)
    host = relative_path.split(os.sep)[0]

    events = []
    unparsed = 0
    total = 0
    with open(full, "r", encoding="utf-8", errors="replace") as f:
        for n, line in enumerate(f, start=1):
            line = line.rstrip("\n")
            if not line.strip():
                continue
            total += 1
            ev = parser(line)
            if ev is None:
                unparsed += 1
                note_missed(relative_path, line)
                continue
            labs = labels.get(n, [])
            ev["host"] = host
            ev["file"] = relative_path
            ev["line_no"] = n
            ev["labels"] = labs
            ev["is_attack"] = bool(labs)
            events.append(ev)

    # how many labelled lines existed vs how many we actually kept
    expected = len(labels)
    kept = sum(1 for e in events if e["is_attack"])
    return events, total, unparsed, expected, kept


def find_logs():
    """Locate the three log types we parse. Returns [(relpath, parser)]."""
    jobs = []

    for full in sorted(glob.glob(os.path.join(GATHER, "*", "logs", "apache2", "*access.log*"))):
        rel = os.path.relpath(full, GATHER)
        if "other_vhosts" in rel:
            continue
        jobs.append((rel, parse_apache))

    for full in sorted(glob.glob(os.path.join(GATHER, "*", "logs", "auth.log"))):
        jobs.append((os.path.relpath(full, GATHER), parse_auth))

    for full in sorted(glob.glob(os.path.join(GATHER, "*", "logs", "openvpn.log"))):
        jobs.append((os.path.relpath(full, GATHER), parse_vpn))

    return jobs


# --------------------------------------------------------------------- main


def main():
    if not os.path.isdir(GATHER):
        print("ERROR: cannot find %s" % GATHER)
        print("Set AIT_ROOT to the folder containing gather/ and labels/.")
        return 1

    jobs = find_logs()
    if not jobs:
        print("ERROR: found no apache/auth/openvpn logs under %s" % GATHER)
        return 1

    print("=" * 78)
    print("READING LOGS")
    print("=" * 78)
    print("%-54s %7s %7s %7s %9s" % ("file", "events", "skipped", "labels", "captured"))
    print("-" * 78)

    all_events = []
    lost_any = False
    for rel, parser in jobs:
        events, total, unparsed, expected, kept = read_log(rel, parser)
        if total == 0:
            continue
        short = rel if len(rel) <= 54 else "..." + rel[-51:]
        flag = ""
        if expected and kept < expected:
            flag = "  <-- LOST"
            lost_any = True
        print("%-54s %7d %7d %7d %9d%s"
              % (short, len(events), unparsed, expected, kept, flag))
        all_events.extend(events)

    if not all_events:
        print("\nERROR: nothing parsed.")
        return 1

    all_events.sort(key=lambda e: e["ts"])

    with open(OUT_FILE, "w", encoding="utf-8") as f:
        for e in all_events:
            row = dict(e)
            row["ts"] = e["ts"].isoformat()
            f.write(json.dumps(row) + "\n")

    n_attack = sum(1 for e in all_events if e["is_attack"])
    print()
    print("=" * 78)
    print("SUMMARY")
    print("=" * 78)
    print("total events        %d" % len(all_events))
    print("attack events       %d" % n_attack)
    print("normal events       %d" % (len(all_events) - n_attack))
    print("time range          %s  ->  %s"
          % (all_events[0]["ts"], all_events[-1]["ts"]))

    by_source = {}
    for e in all_events:
        by_source.setdefault(e["source"], [0, 0])
        by_source[e["source"]][0] += 1
        if e["is_attack"]:
            by_source[e["source"]][1] += 1
    print()
    print("by source:")
    for src in sorted(by_source):
        tot, att = by_source[src]
        print("  %-10s %8d events  %7d attack" % (src, tot, att))

    stages = {}
    for e in all_events:
        for lab in e["labels"]:
            stages[lab] = stages.get(lab, 0) + 1
    if stages:
        print()
        print("attack stages found (AIT labels):")
        for lab in sorted(stages, key=lambda k: -stages[k]):
            print("  %-28s %7d events" % (lab, stages[lab]))

    if MISSED:
        print()
        print("=" * 78)
        print("LINES THE PARSER COULD NOT READ (samples)")
        print("=" * 78)
        for rel in sorted(MISSED):
            print("")
            print("--- %s ---" % rel)
            for s in MISSED[rel]:
                print("    %s" % s)

    print()
    if lost_any:
        print("WARNING: some labelled attack lines were skipped. Fix the parser.")
    else:
        print("OK: every labelled attack line was captured.")
    print("wrote %s" % OUT_FILE)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())