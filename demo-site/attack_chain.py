"""
TripNest attack CHAIN - one narrated, multi-stage attack for the live demo (CSE 499B)
=====================================================================================

Runs ONE realistic break-in attempt against the TripNest demo site, in three
stages that grow louder. SentinelAI should raise a DIFFERENT alert for each
stage on the /live dashboard, so you can tell the story to the examiner:

    Stage 1  Quiet probing   -> "Suspicious Failed Logins"  (Medium)
    Stage 2  Full brute force -> "Brute Force"              (High)
    Stage 3  Stolen password list -> "Credential Stuffing" (High)

This is the natural way a real attacker escalates: first a few careful guesses
to stay under the radar, then a fast brute-force burst on one account, then a
leaked-password list across many accounts. Every request is a real HTTP login
to the demo site, exactly like a real attacker's tool -- nothing is faked.

    python attack_chain.py            full 3-stage story on the real site (~90s)
    python attack_chain.py --quick    two High alerts on the real site (~10s)
    python attack_chain.py --storm    FIVE attacks via the live log feed (~10s)
    python attack_chain.py --target http://192.168.68.100:8080   (two-PC setup)

Three modes, for three situations:

* (no flag) The full three-stage story: quiet probing -> brute force -> stolen
  password list, as real logins on the TripNest site. Best when you have time
  to narrate; needs about ninety seconds because Stage 1 is slow on purpose
  (that slowness is what makes it "suspicious" and not "brute force").

* --quick  The same real-site attack with the slow stage removed: two HIGH
  alerts (Brute Force, then Credential Stuffing) in about ten seconds. Use this
  when you want "a real attack on my own site," fast.

* --storm  The FASTEST and busiest: FIVE different attacks (brute force,
  credential stuffing, password spraying, impossible travel, port scan) within
  about ten seconds. It feeds events to SentinelAI's live log-ingest API -- the
  same interface a real customer's log shipper uses -- describing several
  attackers at once, which a single login form cannot do. The engine really
  detects each one; nothing is a pre-made display.

Needs only Python 3 (no extra packages). Works on Windows, macOS and Linux.

WHY NOT PASSWORD SPRAYING TOO?
SentinelAI tells spraying from stuffing by the passwords used, over the SAME
10-minute, same-IP window. Running a spray right after this chain would be read
as more stuffing (the window already has many different passwords), so it would
not get its own label. Show spraying on its own: reset SentinelAI first, then
run  python attack.py spray.

SAFETY: like attack.py, this refuses any target that is not on a private
network (192.168.x, 10.x, 172.16-31.x) or this computer, so it can never be
pointed at a real website.
"""

import argparse
import ipaddress
import json
import os
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime

DEFAULT_TARGET = "http://localhost:8080"
DEFAULT_SENTINEL = "http://localhost:8000"

# Stage 1 + 2 both hit ONE high-value account, so the story is "one VIP account
# probed, then hammered". The real password is never in our lists: every try
# fails, which is what a real attack looks like.
VICTIM = "rahim@tripnest.demo"

# Stage 1: a few cautious guesses, slow enough to stay under the brute-force
# threshold (that is exactly what makes it "Suspicious", not "Brute Force").
RECON_PASSWORDS = ["winter2026", "rahim2026", "tripnest1", "welcome123"]

# Stage 2: a fast burst from a small wordlist (the top of a real attacker list).
BRUTE_PASSWORDS = ["123456", "password", "12345678", "qwerty", "admin123",
                   "rahim123", "iloveyou", "dhaka2026", "welcome1", "abc123",
                   "letmein", "Passw0rd"]

# Stage 3: a "bought from a breach" list -- each account with its OWN password.
LEAKED = [("karim.hossain@gmail.com", "karim@1990"),
          ("sumaiya.akter@yahoo.com", "sumi2244"),
          ("farhan.rahman@outlook.com", "Farhan!88"),
          ("mehedi.hasan@gmail.com", "mehedi_007"),
          ("arif.chowdhury@gmail.com", "arif*2021"),
          ("priya.das@yahoo.com", "priya#777")]


def check_target_is_private(target: str) -> None:
    """Stop unless the target is on a private network or this computer."""
    host = urllib.parse.urlparse(target).hostname
    if not host:
        sys.exit(f"Not a valid address: {target}")
    try:
        ip = ipaddress.ip_address(socket.gethostbyname(host))
    except (socket.gaierror, ValueError):
        sys.exit(f"Cannot find the address {host}. Is the Mac on the same Wi-Fi?")
    if not (ip.is_private or ip.is_loopback):
        sys.exit(f"Refusing: {host} ({ip}) is not on a private network. "
                 "This tool only attacks the TripNest demo site.")


def try_login(target: str, email: str, password: str) -> str:
    """Send one login attempt. Returns 'FAILED', 'SUCCESS' or an error word."""
    body = urllib.parse.urlencode({"email": email, "password": password}).encode()
    request = urllib.request.Request(
        f"{target}/login", data=body, method="POST",
        headers={"Content-Type": "application/x-www-form-urlencoded",
                 "User-Agent": "TripNest-demo-attacker/1.0"},
    )
    try:
        with urllib.request.urlopen(request, timeout=5):
            return "SUCCESS"
    except urllib.error.HTTPError as err:
        return "FAILED" if err.code == 401 else f"HTTP {err.code}"
    except Exception:
        return "NO ANSWER"


def attempt(target: str, n: int, email: str, password: str) -> None:
    result = try_login(target, email, password)
    print(f"  [{n:2}] {email:<28} {password:<16} -> {result}", flush=True)
    if result == "NO ANSWER":
        sys.exit("\nThe site did not answer. Check: is app.py running, is the "
                 "address right, are both computers on the same Wi-Fi?")


def banner(title: str, detects_as: str, note: str) -> None:
    print("\n" + "=" * 66)
    print(f"  {title}")
    print(f"  SentinelAI should raise:  {detects_as}")
    print(f"  {note}")
    print("=" * 66, flush=True)


def countdown(seconds: int, message: str) -> None:
    """A visible pause, so the audience can watch the alert appear."""
    for left in range(seconds, 0, -1):
        print(f"\r  {message} ({left:>2}s) ", end="", flush=True)
        time.sleep(1)
    print("\r" + " " * 60 + "\r", end="", flush=True)


def run_chain(target: str, fast: bool) -> None:
    # Stage 1 pacing: 22 s between tries makes the burst span about 66 s, just
    # over the 60 s brute-force window, so these read as slow "suspicious"
    # failures rather than a brute-force burst. Do not shorten below ~21 s or
    # Stage 1 will be missed. --fast only shortens the pauses BETWEEN stages.
    recon_gap = 22
    between = 6 if fast else 12

    print(f"\nTarget: {target}  (TripNest demo site)")
    print("Open the SentinelAI /live dashboard on the big screen before you start.")
    print("The whole chain takes about two minutes.")

    banner("STAGE 1 of 3 - Quiet probing (reconnaissance)",
           '"Suspicious Failed Logins"  (Medium)',
           "A few slow guesses on one account, timed to stay under the alarm.")
    for n, pw in enumerate(RECON_PASSWORDS, 1):
        attempt(target, n, VICTIM, pw)
        if n < len(RECON_PASSWORDS):
            countdown(recon_gap, "waiting (staying quiet so it looks harmless)")
    countdown(between, "watch the dashboard: the Medium alert should appear")

    banner("STAGE 2 of 3 - Full brute force",
           '"Brute Force"  (High)',
           f"A fast burst of {len(BRUTE_PASSWORDS)} passwords on {VICTIM}.")
    for n, pw in enumerate(BRUTE_PASSWORDS, 1):
        attempt(target, n, VICTIM, pw)
        time.sleep(0.6)
    countdown(between, "watch the dashboard: the High Brute Force alert should appear")

    banner("STAGE 3 of 3 - Stolen password list",
           '"Credential Stuffing"  (High)',
           f"{len(LEAKED)} different accounts, each with its own leaked password.")
    for n, (email, pw) in enumerate(LEAKED, 1):
        attempt(target, n, email, pw)
        time.sleep(0.8)

    print("\n" + "=" * 66)
    print("  CHAIN COMPLETE. The /live dashboard should now show, in order:")
    print("    1. Suspicious Failed Logins   (Medium)  - the quiet probing")
    print("    2. Brute Force                (High)    - the fast burst")
    print("    3. Credential Stuffing        (High)    - the leaked list")
    print("  One IP, one story, three stages -- a real attacker escalating.")
    print("=" * 66, flush=True)


def run_quick(target: str) -> None:
    """Short version for a tight time slot: two HIGH alerts within ~20 seconds.

    Skips the slow Stage 1 (reconnaissance). The examiner sees live attacks
    appear on the dashboard well inside one minute.
    """
    print(f"\nTarget: {target}  (TripNest demo site)")
    print("Open the SentinelAI /live dashboard on the big screen before you start.")
    print("Quick demo: two High alerts should appear within about 20 seconds.")

    banner("LIVE ATTACK 1 of 2 - Brute force",
           '"Brute Force"  (High)',
           f"A fast burst of {len(BRUTE_PASSWORDS)} passwords on {VICTIM}.")
    for n, pw in enumerate(BRUTE_PASSWORDS, 1):
        attempt(target, n, VICTIM, pw)
        time.sleep(0.3)
    countdown(2, "watch the dashboard: the High Brute Force alert should appear")

    banner("LIVE ATTACK 2 of 2 - Stolen password list",
           '"Credential Stuffing"  (High)',
           f"{len(LEAKED)} different accounts, each with its own leaked password.")
    for n, (email, pw) in enumerate(LEAKED, 1):
        attempt(target, n, email, pw)
        time.sleep(0.3)

    print("\n" + "=" * 66)
    print("  DONE. The /live dashboard should now show two HIGH alerts:")
    print("    1. Brute Force           (High)   - the fast burst")
    print("    2. Credential Stuffing   (High)   - the leaked list")
    print("  All within about 20 seconds, from one attacker IP.")
    print("=" * 66, flush=True)


# =============================================================================
# STORM MODE -- several attackers at once, for the fastest possible demo
# =============================================================================
# The TripNest login path can only ever show about two attack types quickly,
# because every request from this machine arrives at SentinelAI from ONE IP
# address and a login form carries no port or country. To show FIVE different
# attacks within a few seconds -- which is what a short defence slot needs --
# this mode feeds events straight into SentinelAI's live log-ingest API
# (POST /ingest/stream), the SAME interface a real customer's log shipper uses.
# The events describe several different attackers (different IPs, countries and
# ports), so SentinelAI's engine detects five distinct attacks at once. The
# detection is real: the engine, not this script, decides what each one is.

def load_ingest_key() -> str:
    """Read INGEST_API_KEY from the environment, or from sentinelai/.env."""
    key = os.getenv("INGEST_API_KEY", "").strip()
    if key:
        return key
    env_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".env")
    try:
        with open(env_file, encoding="utf-8") as f:
            for line in f:
                if line.startswith("INGEST_API_KEY="):
                    return line.split("=", 1)[1].strip()
    except OSError:
        pass
    return ""


def send_events(sentinel: str, key: str, events: list) -> int:
    """POST one batch of events to SentinelAI; return how many new alerts it raised."""
    body = json.dumps({"events": events}).encode()
    request = urllib.request.Request(
        f"{sentinel}/ingest/stream", data=body, method="POST",
        headers={"Content-Type": "application/json", "X-API-Key": key},
    )
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return int(json.loads(response.read() or b"{}").get("alerts", 0))
    except urllib.error.HTTPError as err:
        if err.code == 401:
            sys.exit("SentinelAI refused the key (401). Check INGEST_API_KEY in sentinelai/.env.")
        if err.code == 503:
            sys.exit("SentinelAI live ingest is off (503). Set a long INGEST_API_KEY in sentinelai/.env.")
        sys.exit(f"SentinelAI answered HTTP {err.code}.")
    except Exception:
        sys.exit(f"Could not reach SentinelAI at {sentinel}. Is the backend running?")


def _fail(ip, user, sig, country=None, port=None):
    e = {"event_time": datetime.now().astimezone().isoformat(timespec="seconds"),
         "source_ip": ip, "username": user, "event_type": "login_failed",
         "status": "failed", "password_sig": sig}
    if country:
        e["country"] = country
    if port is not None:
        e["port"] = port
    return e


def _ok(ip, user, country):
    return {"event_time": datetime.now().astimezone().isoformat(timespec="seconds"),
            "source_ip": ip, "username": user, "event_type": "login_success",
            "status": "success", "country": country}


def _conn(ip, port, country):
    return {"event_time": datetime.now().astimezone().isoformat(timespec="seconds"),
            "source_ip": ip, "username": None, "event_type": "connection",
            "status": "attempt", "port": port, "country": country}


def run_storm(sentinel: str) -> None:
    key = load_ingest_key()
    if not key:
        sys.exit("No INGEST_API_KEY found. Set it in sentinelai/.env (see CADDY_SETUP / docs).")

    stuff_users = ["karim@company.com", "sumaiya@company.com", "tanvir@company.com",
                   "farhan@company.com", "nusrat@company.com", "mehedi@company.com"]
    spray_users = ["admin@company.com", "hr@company.com", "finance@company.com",
                   "ceo@company.com", "support@company.com", "sales@company.com"]
    scan_ports = [21, 22, 23, 25, 80, 110, 143, 443, 445, 3306, 3389, 8080]

    # (title, what it should raise, the batch of events)
    waves = [
        ("Brute force on one account", '"Brute Force" (High)',
         [_fail("185.220.101.44", "admin", f"bf{i}", "Russia") for i in range(8)]),
        ("Stolen password list across accounts", '"Credential Stuffing" (High)',
         [_fail("45.137.21.9", u, f"leak{i}", "Netherlands") for i, u in enumerate(stuff_users)]),
        ("One password sprayed across accounts", '"Password Spraying" (High)',
         [_fail("103.251.167.20", u, "Spray@2026", "Germany") for u in spray_users]),
        ("Same account from two countries", '"Impossible Travel" (High)',
         [_ok("103.108.140.30", "director", "Bangladesh"), _ok("85.214.77.10", "director", "Germany")]),
        ("Port scan across many services", '"Port Scanning" (High)',
         [_conn("198.51.100.23", p, "China") for p in scan_ports]),
    ]

    print(f"\nSentinelAI: {sentinel}   (feeding the live log-ingest API)")
    print("Open the /live dashboard on the big screen before you start.")
    print("Five different attacks will appear within about ten seconds.\n")

    total = 0
    for n, (title, raises, events) in enumerate(waves, 1):
        raised = send_events(sentinel, key, events)
        total += raised
        print(f"  [{n}/5] {title:<38} -> {raises}", flush=True)
        time.sleep(1.8)   # let each alert land on the feed before the next

    print("\n" + "=" * 66)
    print(f"  DONE. SentinelAI raised {total} new alert(s) across five attack types,")
    print("  live, in about ten seconds. The threat level should now read Critical.")
    print("=" * 66, flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run a multi-stage or multi-attacker live demo for SentinelAI.")
    parser.add_argument("--target", default=DEFAULT_TARGET,
                        help=f"TripNest site address (default {DEFAULT_TARGET})")
    parser.add_argument("--sentinel", default=DEFAULT_SENTINEL,
                        help=f"SentinelAI backend address, used by --storm (default {DEFAULT_SENTINEL})")
    parser.add_argument("--fast", action="store_true",
                        help="shorter pauses between stages (the Stage 1 timing is unchanged)")
    parser.add_argument("--quick", action="store_true",
                        help="skip the slow Stage 1; two High alerts in ~10 seconds (real site attack)")
    parser.add_argument("--storm", action="store_true",
                        help="FASTEST: five different attacks in ~10 seconds via the live log-ingest API")
    args = parser.parse_args()

    if args.storm:
        run_storm(args.sentinel.rstrip("/"))
        return

    target = args.target.rstrip("/")
    check_target_is_private(target)
    if args.quick:
        run_quick(target)
    else:
        run_chain(target, args.fast)


if __name__ == "__main__":
    main()
