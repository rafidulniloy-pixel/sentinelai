#!/usr/bin/env python3
"""
detectors.py - the detection rules, kept apart from the scoring machinery.

Every detector has the same shape:

    def detect_something(events, ...) -> list[alert]

where an alert is:

    {"ts": datetime,            when we decided
     "detector": str,           which rule fired
     "subject": str,            who/what it is about (IP, user, host)
     "reason": str,             a sentence an analyst can read
     "evidence": [int, ...],    indexes into the events list
     "hits": int}               how much evidence it has gathered

Two rules every detector in this file follows:

  ONE ALERT PER EPISODE. An attack that lasts twenty minutes produces one
  alert that keeps gathering evidence, not hundreds of identical ones. This
  is the whole point of the project: fewer, better alerts.

  EVIDENCE IS THE CLAIM. Whatever is in "evidence" is what the detector says
  is suspicious, and it is exactly what gets scored against ground truth.
  Never pad it.
"""

from collections import defaultdict, deque

# accounts that programs run as - these should never become a person
SERVICE_ACCOUNTS = {"www-data", "apache", "apache2", "nginx", "nobody", "daemon"}

# event types that mean "somebody gained access", as opposed to background noise
ACCESS_EVENTS = {"vpn_connect", "vpn_established", "login_success", "su_success"}


# --------------------------------------------------------------- web_scan


def detect_web_scan(events, window_seconds=60, threshold=20, quiet_seconds=600):
    """
    Many client errors (4xx) from one IP in a short window means someone is
    probing for pages that do not exist. That is dirb and wpscan.

    Once an IP is being alerted on, EVERY request from it joins the episode,
    not just the failures - which is how a successful request buried inside a
    scan (a webshell upload, for instance) gets noticed. The episode closes
    after quiet_seconds with no requests from that IP.
    """
    alerts = []
    recent = defaultdict(deque)   # ip -> deque of (ts, event index) for 4xx
    open_alert = {}               # ip -> the alert currently gathering
    last_seen = {}                # ip -> ts of that IP's last request

    for idx, e in enumerate(events):
        if e.get("source") != "apache":
            continue
        ip = e.get("src_ip")
        if not ip:
            continue

        now = e["_ts"]

        if ip in open_alert and ip in last_seen:
            if (now - last_seen[ip]).total_seconds() > quiet_seconds:
                del open_alert[ip]
                recent[ip].clear()

        last_seen[ip] = now
        status = e.get("status") or 0
        is_client_error = 400 <= status < 500

        if ip in open_alert:
            a = open_alert[ip]
            a["evidence"].append(idx)
            a["hits"] += 1
            if is_client_error:
                recent[ip].append((now, idx))
            continue

        if not is_client_error:
            continue

        dq = recent[ip]
        dq.append((now, idx))
        while dq and (now - dq[0][0]).total_seconds() > window_seconds:
            dq.popleft()

        if len(dq) >= threshold:
            a = {
                "ts": now,
                "detector": "web_scan",
                "subject": ip,
                "reason": "%d client errors from %s within %ds"
                          % (len(dq), ip, window_seconds),
                "evidence": [i for _t, i in dq],
                "hits": len(dq),
            }
            alerts.append(a)
            open_alert[ip] = a

    return alerts


# ------------------------------------------- service_account_escalation


def detect_service_account_escalation(events):
    """
    A service account becoming a human user is not normal. Web servers run as
    www-data; www-data should never 'su' to a person. When it does, the web
    server has been taken over and whoever took it is now walking around as
    a real user.
    """
    alerts = []
    for idx, e in enumerate(events):
        if e.get("event_type") != "su_success":
            continue
        if (e.get("from_user") or "") not in SERVICE_ACCOUNTS:
            continue
        alerts.append({
            "ts": e["_ts"],
            "detector": "service_account_escalation",
            "subject": "%s -> %s" % (e.get("from_user"), e.get("username")),
            "reason": "service account %s became user %s on %s"
                      % (e.get("from_user"), e.get("username"), e.get("host")),
            "evidence": [idx],
            "hits": 1,
        })
    return alerts


# -------------------------------------------------------- off_hours_access


def detect_off_hours_access(events, start_hour=0, end_hour=5, quiet_seconds=1800):
    """
    THE NAIVE RULE, KEPT ON PURPOSE AS A COMPARISON.

    "Anything after midnight is suspicious." It is the kind of rule that is
    easy to write and miserable to live with: real people do work at night,
    so it buries the few real alerts under hundreds of false ones.

    It is excluded from the shipping system (see ALL_DETECTORS below) and
    reported separately, so the cost of a naive time rule can be measured
    rather than argued about.
    """
    alerts = []
    open_alert = {}
    last_seen = {}

    for idx, e in enumerate(events):
        if e.get("event_type") not in ACCESS_EVENTS:
            continue

        now = e["_ts"]
        if not (start_hour <= now.hour < end_hour):
            continue

        subject = e.get("username") or e.get("src_ip") or e.get("host") or "unknown"

        if subject in open_alert and subject in last_seen:
            if (now - last_seen[subject]).total_seconds() > quiet_seconds:
                del open_alert[subject]
        last_seen[subject] = now

        if subject in open_alert:
            a = open_alert[subject]
            a["evidence"].append(idx)
            a["hits"] += 1
            continue

        a = {
            "ts": now,
            "detector": "off_hours_access",
            "subject": str(subject),
            "reason": "%s at %02d:%02d on %s"
                      % (e.get("event_type"), now.hour, now.minute, e.get("host")),
            "evidence": [idx],
            "hits": 1,
        }
        alerts.append(a)
        open_alert[subject] = a

    return alerts


# --------------------------------------------------- new_source_off_hours


def detect_new_source_off_hours(events, start_hour=0, end_hour=5,
                                warmup_hours=24, quiet_seconds=1800):
    """
    A source address nobody has ever seen before, connecting in the small
    hours, is a different claim from "somebody worked late".

    The detector spends warmup_hours learning which addresses belong here and
    raises nothing during that time. After that, a first-ever appearance from
    an address during off-hours opens one alert, and the rest of that
    session's activity joins it.

    Why this beats the naive rule: your own staff keep the same addresses, so
    they stop being new after their first day. An intruder's address is new
    by definition.
    """
    if not events:
        return []

    alerts = []
    seen_ips = set()
    open_alert = {}
    last_seen = {}
    warmup_end = events[0]["_ts"].timestamp() + warmup_hours * 3600

    for idx, e in enumerate(events):
        ip = e.get("src_ip")
        now = e["_ts"]

        # during warm-up we only learn
        if now.timestamp() < warmup_end:
            if ip:
                seen_ips.add(ip)
            continue

        if e.get("event_type") not in ACCESS_EVENTS or not ip:
            if ip:
                seen_ips.add(ip)
            continue

        subject = ip
        if subject in open_alert and subject in last_seen:
            if (now - last_seen[subject]).total_seconds() > quiet_seconds:
                del open_alert[subject]

        if subject in open_alert:
            last_seen[subject] = now
            a = open_alert[subject]
            a["evidence"].append(idx)
            a["hits"] += 1
            continue

        is_new = ip not in seen_ips
        off_hours = start_hour <= now.hour < end_hour
        seen_ips.add(ip)

        if not (is_new and off_hours):
            continue

        last_seen[subject] = now
        who = e.get("username") or "unknown user"
        a = {
            "ts": now,
            "detector": "new_source_off_hours",
            "subject": ip,
            "reason": "first-ever connection from %s at %02d:%02d (%s, %s)"
                      % (ip, now.hour, now.minute, who, e.get("event_type")),
            "evidence": [idx],
            "hits": 1,
        }
        alerts.append(a)
        open_alert[subject] = a

    return alerts


# ---------------------------------------------------------- sudo_after_su


def detect_sudo_after_su(events, within_seconds=1800):
    """
    Switching user is normal. Switching user and then immediately running
    root commands is how an intruder explores a machine they just got into.

    We remember every 'su' and watch what that user does next on that host.
    All the commands belong to one alert - the session, not each command.
    """
    alerts = []
    last_su = {}       # (host, user) -> (ts, event index)
    open_alert = {}    # (host, user) -> the alert gathering commands

    for idx, e in enumerate(events):
        etype = e.get("event_type")
        host = e.get("host")
        user = e.get("username")
        if not user:
            continue
        key = (host, user)

        if etype == "su_success":
            last_su[key] = (e["_ts"], idx)
            open_alert.pop(key, None)
            continue

        if etype != "sudo_command":
            continue
        if key not in last_su:
            continue

        su_ts, su_idx = last_su[key]
        gap = (e["_ts"] - su_ts).total_seconds()
        if gap < 0 or gap > within_seconds:
            continue

        if key in open_alert:
            a = open_alert[key]
            a["evidence"].append(idx)
            a["hits"] += 1
            continue

        a = {
            "ts": e["_ts"],
            "detector": "sudo_after_su",
            "subject": "%s@%s" % (user, host),
            "reason": "%s ran root commands %.0fs after switching user on %s"
                      % (user, gap, host),
            "evidence": [su_idx, idx],
            "hits": 2,
        }
        alerts.append(a)
        open_alert[key] = a

    return alerts


# ------------------------------------------------------------------ registry

# The shipping system. These run together and their combined score is the
# number we report.
ALL_DETECTORS = [
    ("web_scan", detect_web_scan),
    ("service_account_escalation", detect_service_account_escalation),
    ("new_source_off_hours", detect_new_source_off_hours),
    ("sudo_after_su", detect_sudo_after_su),
]

# Measured and reported, but NOT part of the shipping system. These exist so
# we can show what a naive rule costs instead of asserting it.
COMPARISON_DETECTORS = [
    ("off_hours_access (naive)", detect_off_hours_access),
]