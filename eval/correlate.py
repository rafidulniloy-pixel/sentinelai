#!/usr/bin/env python3
"""
correlate.py - join separate alerts into one incident with a timeline.

Four alerts about one break-in are four things to investigate. One incident
with a timeline is one thing to investigate, and it tells a story:

    03:01  a stranger connected to the VPN
    03:57  that stranger scanned the website
    03:58  uploaded a webshell
    04:37  the web server became a person, then root

The whole value of this file is turning the first into the second.

Used by the evaluation (eval/score.py) and, later, by the live engine:

    from correlate import correlate
    incidents = correlate(alerts, events)

It is a pure function. No database, no network, no printing. Give it alerts
and events, get incidents back. That makes it safe for two people to work on
the project at once: nothing else in the codebase has to change.
"""

import re
from collections import defaultdict

# How long two pieces of activity can be apart and still be the same
# incident. One hour: an attacker who pauses longer than that is treated as
# a fresh incident, which is also how a human analyst would see it.
JOIN_SECONDS = 3600

# How serious each detector is on its own, 0-100. Documented here so the
# score can be explained to an analyst instead of appearing by magic.
SEVERITY = {
    "new_source_off_hours": 30,     # someone unknown arrived
    "off_hours_access": 25,         # someone arrived at an odd time
    "web_scan": 45,                 # someone is looking for a way in
    "service_account_escalation": 85,   # a program became a person
    "sudo_after_su": 90,            # that person became root
}
DEFAULT_SEVERITY = 40

# Each extra detector that agrees adds this much. Several independent rules
# firing on the same actor is much stronger evidence than one firing loudly.
CORROBORATION_BONUS = 6

# OpenVPN writes exactly one line when it hands an address to a client:
#   jhall/192.168.230.122:53581 MULTI_sva: pool returned IPv4=10.9.0.10, ...
# Only that line is trustworthy. Other lines (PUSH_REPLY, routes) mention the
# server's own gateway address, which belongs to everybody and to nobody.
POOL_RE = re.compile(r"pool returned IPv4=(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})")


# ------------------------------------------------------- identity resolution


def build_identity_links(events):
    """
    Find out which names and addresses belong to the same actor.

    The durable link is between the address a client dials in FROM and the
    certificate name it logs in AS. We read it off the line where the VPN
    hands out an address, because that is the first line carrying both.

    Two things we deliberately do NOT link:

      * the handed-out pool address (10.9.0.x). The VPN reuses those between
        people - the same address went to one employee on Monday and to the
        attacker on Thursday - so treating it as an identity would merge
        unrelated people.

      * any address merely mentioned in a message. PUSH_REPLY lines name the
        VPN server's own gateway, which belongs to every user at once.

    Returns a list of sets, each holding identifiers that are one actor, for
    example {"192.168.230.122", "jhall"}.
    """
    links = []
    seen = set()
    for e in events:
        if e.get("source") != "vpn":
            continue
        if not POOL_RE.search(e.get("message") or ""):
            continue

        outer = e.get("src_ip")
        user = e.get("username")
        if not outer or not user:
            continue

        key = (outer, user)
        if key in seen:
            continue
        seen.add(key)
        links.append({outer, user})
    return links


class Union:
    """Tiny union-find. Keeps track of which identifiers are the same actor."""

    def __init__(self):
        self.parent = {}

    def find(self, x):
        self.parent.setdefault(x, x)
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a, b):
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[ra] = rb

    def groups(self):
        out = defaultdict(set)
        for x in self.parent:
            out[self.find(x)].add(x)
        return list(out.values())


# ------------------------------------------------------------ alert entities


def alert_entities(alert, events):
    """
    Everything an alert is about: addresses, usernames, machines.

    Taken from the alert's own evidence rather than its wording, so a new
    detector works with this file without anyone editing it.
    """
    ips, users, hosts = set(), set(), set()
    for i in alert.get("evidence", []):
        if i < 0 or i >= len(events):
            continue
        e = events[i]
        if e.get("src_ip"):
            ips.add(e["src_ip"])
        if e.get("username"):
            users.add(e["username"])
        if e.get("from_user"):
            users.add(e["from_user"])
        if e.get("host"):
            hosts.add(e["host"])
    return ips, users, hosts


# ---------------------------------------------------------------- correlate


def correlate(alerts, events, join_seconds=JOIN_SECONDS):
    """
    Group alerts into incidents.

    Two alerts belong together when they are about the same actor - sharing
    an address, a username or a machine, after VPN addresses have been
    resolved - and happen within join_seconds of each other.

    Returns a list of incidents, oldest first.
    """
    if not alerts:
        return []

    ordered = sorted(alerts, key=lambda a: a["ts"])

    # identifiers that are known to be the same actor
    u = Union()
    for group in build_identity_links(events):
        items = list(group)
        for other in items[1:]:
            u.union(items[0], other)

    # what each alert is about
    facts = []
    for a in ordered:
        ips, users, hosts = alert_entities(a, events)
        # resolve each address and name through the identity map, so the
        # attacker's two VPN addresses collapse to one actor
        resolved = set()
        for ip in ips:
            resolved.add(u.find(ip))
        for name in users:
            resolved.add(u.find(name))
        facts.append({
            "alert": a,
            "ips": ips,
            "users": users,
            "hosts": hosts,
            "actors": resolved,
        })

    # join alerts that share an actor or a machine and are close in time
    incidents = []
    for f in facts:
        a = f["alert"]
        placed = None
        for inc in incidents:
            if (a["ts"] - inc["last_seen"]).total_seconds() > join_seconds:
                continue
            same_actor = bool(f["actors"] & inc["_actors"])
            same_machine = bool(f["hosts"] & inc["_hosts"])
            same_address = bool(f["ips"] & inc["_ips"])
            same_user = bool(f["users"] & inc["_users"])
            if same_actor or same_address or same_user or same_machine:
                placed = inc
                break

        if placed is None:
            placed = {
                "id": len(incidents) + 1,
                "first_seen": a["ts"],
                "last_seen": a["ts"],
                "alerts": [],
                "_actors": set(),
                "_ips": set(),
                "_users": set(),
                "_hosts": set(),
            }
            incidents.append(placed)

        placed["alerts"].append(a)
        placed["_actors"] |= f["actors"]
        placed["_ips"] |= f["ips"]
        placed["_users"] |= f["users"]
        placed["_hosts"] |= f["hosts"]
        if a["ts"] < placed["first_seen"]:
            placed["first_seen"] = a["ts"]
        if a["ts"] > placed["last_seen"]:
            placed["last_seen"] = a["ts"]

    incidents = merge_incidents(incidents, join_seconds)

    for n, inc in enumerate(incidents, start=1):
        inc["id"] = n
        finish(inc)
    return incidents


def _gap(a, b):
    """Seconds between two incidents. Zero if they overlap in time."""
    return max((b["first_seen"] - a["last_seen"]).total_seconds(),
               (a["first_seen"] - b["last_seen"]).total_seconds(),
               0.0)


def _shares(a, b):
    return bool(a["_actors"] & b["_actors"]
                or a["_ips"] & b["_ips"]
                or a["_users"] & b["_users"]
                or a["_hosts"] & b["_hosts"])


def _absorb(a, b):
    a["alerts"].extend(b["alerts"])
    for key in ("_actors", "_ips", "_users", "_hosts"):
        a[key] |= b[key]
    a["first_seen"] = min(a["first_seen"], b["first_seen"])
    a["last_seen"] = max(a["last_seen"], b["last_seen"])


def merge_incidents(incidents, join_seconds):
    """
    Join incidents that turned out to be the same one.

    Alerts arrive in time order, so an incident can pick up a new name or
    address long after an earlier incident was set aside. The VPN login at
    03:01 is only recognisable as the same person once the escalation at
    04:37 reveals the username. Without this pass, one break-in is reported
    as two.

    Repeats until nothing more can be merged, because merging two incidents
    can make a third one match as well.
    """
    merged = True
    while merged:
        merged = False
        for i in range(len(incidents)):
            for j in range(i + 1, len(incidents)):
                a, b = incidents[i], incidents[j]
                if _gap(a, b) > join_seconds:
                    continue
                if not _shares(a, b):
                    continue
                _absorb(a, b)
                incidents.pop(j)
                merged = True
                break
            if merged:
                break

    incidents.sort(key=lambda x: x["first_seen"])
    return incidents


# ------------------------------------------------------------------ scoring


def finish(inc):
    """Fill in an incident's risk score, title and timeline."""
    names = []
    for a in inc["alerts"]:
        if a["detector"] not in names:
            names.append(a["detector"])
    inc["detectors"] = names

    worst = max(SEVERITY.get(n, DEFAULT_SEVERITY) for n in names)
    bonus = CORROBORATION_BONUS * (len(names) - 1)
    inc["risk"] = min(100, worst + bonus)
    inc["risk_explanation"] = (
        "%d from the most serious signal (%s), plus %d for %d other rule(s) "
        "agreeing about the same actor"
        % (worst,
           max(names, key=lambda n: SEVERITY.get(n, DEFAULT_SEVERITY)),
           bonus, len(names) - 1)
    )

    if inc["risk"] >= 80:
        inc["level"] = "critical"
    elif inc["risk"] >= 60:
        inc["level"] = "high"
    elif inc["risk"] >= 40:
        inc["level"] = "medium"
    else:
        inc["level"] = "low"

    if "sudo_after_su" in names or "service_account_escalation" in names:
        inc["title"] = "Server compromised - attacker gained administrator access"
    elif "web_scan" in names:
        inc["title"] = "Website being probed for weaknesses"
    else:
        inc["title"] = "Unusual access"

    inc["timeline"] = [
        {"ts": a["ts"], "detector": a["detector"], "reason": a["reason"],
         "evidence_count": a.get("hits", len(a.get("evidence", [])))}
        for a in sorted(inc["alerts"], key=lambda x: x["ts"])
    ]

    inc["ips"] = sorted(inc.pop("_ips"))
    inc["users"] = sorted(inc.pop("_users"))
    inc["hosts"] = sorted(inc.pop("_hosts"))
    inc.pop("_actors", None)
    inc["duration_seconds"] = (inc["last_seen"] - inc["first_seen"]).total_seconds()
    inc["evidence_count"] = sum(len(a.get("evidence", [])) for a in inc["alerts"])
    return inc