"""
TripNest Travels - DEMO victim website for the SentinelAI live demo (CSE 499B)
=============================================================================

TripNest Travels is a FICTIONAL travel agency. This small website stands in
for a real SME's website so we can show SentinelAI detecting attacks live,
without ever touching a real company's system.

    attacker PC --(Wi-Fi)--> this site (port 8080) --connector--> SentinelAI
                                                                 /ingest/stream
                                                                      |
                                                       /live dashboard (port 3000)

THE CONNECTOR (the part a real SME would install):
  Every login attempt on this site is reported to SentinelAI as one event:
      event_type = login_success / login_failed   (live.py reads these directly)
      status     = success / failed
      source_ip  = the IP address that sent the login form
      username   = the email that was tried
      event_time = local time WITH the timezone (e.g. +06:00). Without the
                   timezone, live.py would read the time as UTC and a normal
                   10 am Dhaka login would look like 4 am -> false Off-Hours alert.

SECURITY RULES FOLLOWED HERE:
  * The SentinelAI key (INGEST_API_KEY) is read on the SERVER from sentinelai/.env.
    It is never written in this file and never sent to the browser.
  * Real passwords are never sent to SentinelAI. Only a short HMAC fingerprint
    (password_sig) goes out, made with a random secret that lives only in this
    program's memory. SentinelAI needs it to tell Credential Stuffing (many
    different passwords) from Password Spraying (one password, many accounts).
  * Demo passwords are stored as salted PBKDF2 hashes, never as plain text.
  * Wrong email and wrong password give the same message and take the same
    time, so an attacker cannot find out which emails exist.
  * Everything a visitor typed is HTML-escaped before it is shown on a page.
  * The site trusts only the real connection IP, not an X-Forwarded-For header
    (an attacker could fake that header to hide).
  * If SentinelAI is down or slow, the site keeps working: events are sent by
    a background thread, so a login never waits for SentinelAI.

ON PURPOSE: this site has no lockout or rate limit. It plays the victim, so
the attack must be able to continue while SentinelAI detects it. SentinelAI
detects and explains; it does not block.

HOW TO RUN (from the sentinelai folder, on the Mac):
    backend/.venv/bin/python demo-site/app.py
Then open http://localhost:8080 . The startup message prints the address the
attacker PC should use.
"""

import hashlib
import hmac
import html
import json
import os
import queue
import secrets
import socket
import threading
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path

import uvicorn
from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse

# ----------------------------------------------------------------- settings
SITE_PORT = int(os.getenv("SITE_PORT", "8080"))  # not 5000: macOS AirPlay uses it
SENTINEL_URL = os.getenv("SENTINEL_URL", "http://localhost:8000").rstrip("/")
ENV_FILE = Path(__file__).resolve().parent.parent / ".env"   # sentinelai/.env


def load_ingest_key() -> str:
    """Read INGEST_API_KEY from the environment, or else from sentinelai/.env."""
    key = os.getenv("INGEST_API_KEY", "").strip()
    if key:
        return key
    if ENV_FILE.exists():
        for line in ENV_FILE.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line.startswith("INGEST_API_KEY="):
                return line.split("=", 1)[1].strip().strip('"').strip("'")
    return ""


INGEST_KEY = load_ingest_key()

# ------------------------------------------------------------ demo accounts
# Fictional customers. Passwords are hashed the moment the program starts.
DEMO_ACCOUNTS = {
    "rahim@tripnest.demo": ("Rahim Uddin", "CoxBazar#2026"),
    "nusrat@tripnest.demo": ("Nusrat Jahan", "Sajek@Hills9"),
    "tanvir@tripnest.demo": ("Tanvir Ahmed", "Sylhet!Tea77"),
}
PBKDF2_ROUNDS = 100_000


def _hash(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ROUNDS)


USERS = {}
for _email, (_name, _pw) in DEMO_ACCOUNTS.items():
    _salt = secrets.token_bytes(16)
    USERS[_email] = {"name": _name, "salt": _salt, "hash": _hash(_pw, _salt)}
del _email, _name, _pw, _salt

# Used for unknown emails, so every login attempt costs the same time.
_DUMMY_SALT = secrets.token_bytes(16)
_DUMMY_HASH = _hash(secrets.token_urlsafe(16), _DUMMY_SALT)


def check_login(email: str, password: str):
    """Return the customer's name if email + password are right, else None."""
    user = USERS.get(email)
    salt = user["salt"] if user else _DUMMY_SALT
    expected = user["hash"] if user else _DUMMY_HASH
    ok = hmac.compare_digest(_hash(password, salt), expected)
    return user["name"] if (user and ok) else None


# ---------------------------------------------------------------- connector
_SIG_SECRET = secrets.token_bytes(32)     # in memory only, new on every start
_outbox: "queue.Queue[dict]" = queue.Queue(maxsize=5000)


def password_sig(password: str) -> str:
    """A short one-way fingerprint. The same password gives the same value
    while this program runs; the password itself cannot be read back."""
    return hmac.new(_SIG_SECRET, password.encode("utf-8"), hashlib.sha256).hexdigest()[:16]


def report_login(ip: str, username: str, success: bool, password: str) -> None:
    """Queue one login event for SentinelAI. Never blocks the visitor."""
    if not INGEST_KEY:
        return
    event = {
        "event_time": datetime.now().astimezone().isoformat(timespec="seconds"),
        "source_ip": ip[:64],
        "username": username[:256],
        "event_type": "login_success" if success else "login_failed",
        "status": "success" if success else "failed",
    }
    if not success:
        event["password_sig"] = password_sig(password)
    try:
        _outbox.put_nowait(event)
    except queue.Full:
        print("[connector] queue full - one event dropped")


def _sender() -> None:
    """Background thread: sends queued events to SentinelAI, in order."""
    while True:
        batch = [_outbox.get()]
        while len(batch) < 50:                      # group events that piled up
            try:
                batch.append(_outbox.get_nowait())
            except queue.Empty:
                break
        request = urllib.request.Request(
            f"{SENTINEL_URL}/ingest/stream",
            data=json.dumps({"events": batch}).encode("utf-8"),
            method="POST",
            headers={"Content-Type": "application/json", "X-API-Key": INGEST_KEY},
        )
        try:
            with urllib.request.urlopen(request, timeout=3) as response:
                result = json.loads(response.read() or b"{}")
            sent = f"[connector] sent {len(batch)} event(s)"
            if result.get("alerts"):
                sent += f"  ->  SentinelAI raised {result['alerts']} new alert(s)"
            print(sent)
        except urllib.error.HTTPError as err:
            if err.code == 401:
                print("[connector] SentinelAI refused the key (401). Check INGEST_API_KEY in .env")
            elif err.code == 503:
                print("[connector] SentinelAI live ingest is off (503). Set INGEST_API_KEY in .env")
            else:
                print(f"[connector] SentinelAI answered HTTP {err.code}")
        except Exception:
            print(f"[connector] SentinelAI not reachable at {SENTINEL_URL} - is the backend running?")


# -------------------------------------------------------------------- pages
# Everything below is presentation only. Images are drawn in code (inline SVG),
# so the site needs no internet at the venue and uses no third-party artwork.

TOURS = [
    ("Cox's Bazar Beach Escape", "3 days / 2 nights", "BDT 12,500", "Beach", "#0ea5e9", "#22d3ee"),
    ("Sajek Valley Cloud Trip", "2 days / 1 night", "BDT 8,900", "Hills", "#6366f1", "#a78bfa"),
    ("Sylhet Tea Garden Tour", "3 days / 2 nights", "BDT 10,200", "Nature", "#059669", "#34d399"),
    ("Bandarban Hill Adventure", "4 days / 3 nights", "BDT 14,800", "Adventure", "#ea580c", "#fbbf24"),
]

# World land mask: one character per 3 x 3 degree cell, latitude 81N to 57S,
# longitude 180W to 180E ('#' = land). Generated from a public land/sea mask.
LANDMASK = """
............................#...######.#############.##........................###.........#............................
..........................##....###.##################...........#.#....................................................
.......................##...#####........############..........................#.........#########........##.#..........
..................#######..#..#####.......##########.........................#.....#.##.###############....###..........
.....#########.######.##.###.#..#.####.....########..............#######....#...##.#..##############################.###
###.###########################....####...######......#.........########..##############################################
.....#########################......##.....###................####.#####################################################
....######....##############......###.........................####....#########################################...##....
.......##......###############....######.................##.....#..#######################################......##......
................#################.#######................#.#...############################################.....#.......
.................#######################..................##.###############################################............
..................#####################.##................##################################################............
...................####################.....................####.#####.###################################.#............
...................#################.....................####...#.###.....#############################.................
...................###############.......................####....#.#.##############################.#.#.................
...................###############..........................####........############################..#..##.............
.....................############........................#######........############################...#................
.....................#########.##........................###################.########################...................
......................######............................###############.#####.######################....................
........................###............................#################.######...#################.#...................
.........................###..#...##..................##################.#######...######..#####........................
..........................#####...#....................##################.#####.....####...####.....#...................
.............................###......................#######################........##......###....#...................
...............................#.......................###################...........##.......##........................
................................##.#####................#####################...........................................
..................................#######................###..##############.................#..........................
..................................#########....................#############................#....##.....................
.............................#...###########...................###########...................##.###.....................
.................................##############................##########.....................##.##.#...###...#.........
.................................###############................#########.................................###...........
..................................##############................#########..................................#.#..........
..................................#############..................#########..............................##.#............
...................................############.................##########..#.........................###..#............
....................................###########.................########...#.........................########..........#
.....................................#########...................#######...#..#....................###########..........
....................................#########....................#######...#......................############..........
....................................########.....................######...........................#############.........
....................................#######.......................####............................#############.........
....................................######........................###..............................##....######.........
....................................#####.................................................................####..........
....................................####..............................................................................#.
....................................##......................................................................#........#..
....................................##..............................................................................#...
...................................###..................................................................................
...................................##...................................................................................
....................................##..................................................................................
........................................................................................................................
""".strip("\n")

CELL = 10                     # SVG units per 3-degree cell
MAP_W, MAP_H = 1200, 470
VIEW_X = 350                  # shifts the map so Dhaka sits between the text and the login card


def _xy(lon: float, lat: float):
    return (lon + 180) / 3 * CELL, (81 - lat) / 3 * CELL + CELL / 2


def _world_svg() -> str:
    dots = []
    for row, line in enumerate(LANDMASK.splitlines()):
        for col, ch in enumerate(line):
            if ch == "#":   # drawn twice, side by side, so the world can wrap around
                for shift in (0, MAP_W):
                    dots.append(f"M{col * CELL + 5 + shift} {row * CELL + 5}h0")
    dhaka = _xy(90.4, 23.8)
    routes = []
    for lon, lat in [(-0.1, 51.5), (55.3, 25.2), (100.5, 13.7), (103.8, 1.35), (139.7, 35.7)]:
        x, y = _xy(lon, lat)
        cx, cy = (dhaka[0] + x) / 2, min(dhaka[1], y) - abs(dhaka[0] - x) * 0.35 - 20
        routes.append((f"M{dhaka[0]:.0f} {dhaka[1]:.0f} Q{cx:.0f} {cy:.0f} {x:.0f} {y:.0f}", x, y))
    route_paths = "".join(f'<path class="route" d="{d}"/><circle class="city" cx="{x:.0f}" cy="{y:.0f}" r="5"/>'
                          for d, x, y in routes)
    plane_route = routes[0][0]          # Dhaka -> London
    return f"""
<svg class="worldmap" viewBox="{VIEW_X} 0 {MAP_W} {MAP_H}" preserveAspectRatio="xMidYMid slice" aria-hidden="true">
  <path class="land" d="{''.join(dots)}"/>
  {route_paths}
  <circle class="pulse" cx="{dhaka[0]:.0f}" cy="{dhaka[1]:.0f}" r="7"/>
  <circle class="home" cx="{dhaka[0]:.0f}" cy="{dhaka[1]:.0f}" r="7"/>
  <text class="label" x="{dhaka[0] + 12:.0f}" y="{dhaka[1] + 22:.0f}">Dhaka</text>
  <g class="plane">
    <path d="M0 -5 L5 0 L0 5 L1.5 1.2 L-7 1.6 L-9 5 L-11 5 L-9.6 0 L-11 -5 L-9 -5 L-7 -1.6 L1.5 -1.2 Z
             M-2 -1.4 L-6 -11 L-3.5 -11 L3 -1.3 Z M-2 1.4 L-6 11 L-3.5 11 L3 1.3 Z"
          transform="scale(1.6)"/>
    <animateMotion dur="9s" repeatCount="indefinite" rotate="auto" path="{plane_route}"/>
  </g>
</svg>"""


WORLD_SVG = ""                # built once at start-up (see bottom of file)

STYLE = """
*{box-sizing:border-box}
body{margin:0;font-family:-apple-system,"Segoe UI",Roboto,sans-serif;background:#f4f7fb;color:#13253a}
a{color:inherit}
.demo{background:#fff4d6;color:#7a5600;text-align:center;padding:7px;font-size:13px}
header{position:relative;z-index:3;display:flex;justify-content:space-between;align-items:center;
  padding:18px 6vw;color:#fff}
.logo{display:flex;align-items:center;gap:10px;font-size:22px;font-weight:700;letter-spacing:.3px}
.logo svg{width:30px;height:30px}
nav a{margin-left:26px;text-decoration:none;opacity:.85;font-size:15px}
nav a:hover{opacity:1}
.hero{position:relative;overflow:hidden;color:#fff;
  background:radial-gradient(1200px 500px at 75% 10%,#1d6fa5 0%,transparent 60%),
             linear-gradient(160deg,#071a33 0%,#0b3561 55%,#0f4c75 100%)}
.worldmap{position:absolute;inset:0;width:100%;height:100%;z-index:0}
.shade{position:absolute;inset:0;z-index:1;pointer-events:none;
  background:linear-gradient(90deg,rgba(7,26,51,.72) 0%,rgba(7,26,51,.35) 28%,transparent 40%)}
.land{stroke:#8ecdf7;stroke-width:5.2;stroke-linecap:round;opacity:.33}
.route{fill:none;stroke:#fbbf24;stroke-width:1.6;stroke-dasharray:5 7;opacity:.75}
.city{fill:#fbbf24;opacity:.9}
.home{fill:#f97316}
.pulse{fill:#f97316;opacity:.6;transform-box:fill-box;transform-origin:center;
  animation:pulse 2s ease-out infinite}
@keyframes pulse{from{transform:scale(1);opacity:.6}to{transform:scale(4);opacity:0}}
.label{fill:#ffd9a8;font-size:18px;font-weight:600}
.plane path{fill:#fff}
.hero-inner{position:relative;z-index:2;display:grid;grid-template-columns:1.25fr 1fr;gap:48px;
  align-items:center;padding:40px 6vw 90px}
.kicker{display:inline-block;background:rgba(255,255,255,.12);border:1px solid rgba(255,255,255,.25);
  padding:6px 14px;border-radius:999px;font-size:13px;letter-spacing:.4px}
.hero h1{font-size:46px;line-height:1.1;margin:18px 0 14px}
.hero h1 span{color:#fbbf24}
.hero p.lead{font-size:18px;opacity:.85;max-width:520px;line-height:1.55;margin:0}
.stats{display:flex;gap:34px;margin-top:30px}
.stats b{display:block;font-size:26px}.stats small{opacity:.7}
.login{background:rgba(255,255,255,.97);color:#13253a;border-radius:18px;padding:30px;
  box-shadow:0 30px 60px rgba(0,0,0,.35)}
.login h2{margin:0 0 4px}.login .sub{color:#5b6b7b;margin:0 0 6px;font-size:14px}
form label{display:block;font-size:14px;margin:14px 0 5px;font-weight:600}
form input{width:100%;padding:12px;border:1px solid #c9d3de;border-radius:10px;font-size:15px}
form input:focus{outline:2px solid #0ea5e9;border-color:transparent}
button{margin-top:20px;width:100%;padding:13px;border:0;border-radius:10px;font-size:16px;
  font-weight:600;color:#fff;cursor:pointer;background:linear-gradient(90deg,#0f4c75,#0ea5e9)}
.error{background:#fde8e8;color:#9b1c1c;padding:10px 12px;border-radius:10px;font-size:14px;margin:12px 0 0}
.ok{background:#e6f6ec;color:#1e6b3a;padding:12px;border-radius:10px;font-weight:600}
main{max-width:1100px;margin:0 auto;padding:46px 24px 10px}
main h2{font-size:26px;margin:0 0 18px}
.tours{display:grid;grid-template-columns:repeat(4,1fr);gap:18px}
.card{background:#fff;border-radius:16px;overflow:hidden;box-shadow:0 6px 20px rgba(15,40,70,.08)}
.card .top{height:96px;position:relative}
.card .top span{position:absolute;left:14px;bottom:12px;background:rgba(255,255,255,.9);
  color:#13253a;font-size:12px;font-weight:700;padding:4px 10px;border-radius:999px}
.card .body{padding:16px}
.card h3{margin:0 0 6px;font-size:16px}.card p{margin:0;color:#5b6b7b;font-size:14px}
.price{color:#0f4c75;font-weight:700;margin-top:10px!important}
footer{text-align:center;color:#8a97a5;font-size:13px;margin:40px 0}
@media(max-width:900px){.hero-inner{grid-template-columns:1fr}.tours{grid-template-columns:1fr 1fr}
  .hero h1{font-size:36px}nav{display:none}}
"""

LOGO = ('<svg viewBox="0 0 24 24" fill="none" stroke="#fbbf24" stroke-width="1.8">'
        '<circle cx="12" cy="12" r="9.5"/><path d="M2.5 12h19M12 2.5c3 3.2 3 15.8 0 19'
        'M12 2.5c-3 3.2-3 15.8 0 19"/></svg>')


def page(hero_side: str, lead: str = "") -> str:
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>TripNest Travels (demo)</title><style>{STYLE}</style></head>
<body>
<div class="demo">Demo website for the SentinelAI live demo. TripNest Travels is a fictional company.</div>
<section class="hero">
  {WORLD_SVG}
  <div class="shade"></div>
  <header>
    <div class="logo">{LOGO}TripNest Travels</div>
    <nav><a href="/">Tours</a><a href="/">Destinations</a><a href="/">Deals</a><a href="/">Contact</a></nav>
  </header>
  <div class="hero-inner">
    <div>
      <span class="kicker">From Dhaka to the world</span>
      <h1>Explore Bangladesh<br><span>and beyond</span></h1>
      <p class="lead">{lead or "Hand-picked tours, flights and hotels for families and friends. Book online in minutes."}</p>
      <div class="stats"><div><b>120+</b><small>tour packages</small></div>
        <div><b>35</b><small>countries</small></div><div><b>4.8/5</b><small>traveller rating</small></div></div>
    </div>
    {hero_side}
  </div>
</section>
<main>{tours_html()}</main>
<footer>TripNest Travels (fictional) &middot; protected by SentinelAI</footer>
</body></html>"""


def tours_html() -> str:
    cards = "".join(
        f'<div class="card"><div class="top" style="background:linear-gradient(135deg,{c1},{c2})">'
        f'<span>{tag}</span></div><div class="body"><h3>{name}</h3><p>{days}</p>'
        f'<p class="price">{price}</p></div></div>'
        for name, days, price, tag, c1, c2 in TOURS
    )
    return f'<h2>Popular tours</h2><div class="tours">{cards}</div>'


def login_html(error: str = "") -> str:
    message = f'<p class="error">{html.escape(error)}</p>' if error else ""
    return f"""
<div class="login">
  <h2>Customer login</h2><p class="sub">Manage your bookings and e-tickets</p>{message}
  <form method="post" action="/login" autocomplete="off">
    <label for="email">Email</label>
    <input id="email" name="email" type="email" required maxlength="200" placeholder="you@example.com">
    <label for="password">Password</label>
    <input id="password" name="password" type="password" required maxlength="200">
    <button type="submit">Log in</button>
  </form>
</div>"""


# ---------------------------------------------------------------------- app
WORLD_SVG = _world_svg()

app = FastAPI(title="TripNest Travels (demo)", docs_url=None, redoc_url=None)


@app.get("/", response_class=HTMLResponse)
def home():
    return page(login_html())


@app.post("/login", response_class=HTMLResponse)
def login(request: Request, email: str = Form(""), password: str = Form("")):
    email = email.strip().lower()[:200]
    password = password[:200]
    ip = request.client.host if request.client else "unknown"

    name = check_login(email, password)
    report_login(ip, email or "-", name is not None, password)

    if name:
        welcome = (f'<div class="login"><p class="ok">Welcome back, {html.escape(name)}!</p>'
                   f'<p class="sub" style="margin-top:14px">You have no upcoming bookings. '
                   f'<a href="/">Log out</a></p></div>')
        return page(welcome, lead=f"Good to see you again, {html.escape(name)}. Where to next?")
    return HTMLResponse(page(login_html("Incorrect email or password.")), status_code=401)


@app.get("/health")
def health():
    return {"status": "ok", "site": "TripNest Travels (demo)", "connector": bool(INGEST_KEY)}


# -------------------------------------------------------------------- start
def lan_ip() -> str:
    """This computer's address on the Wi-Fi / hotspot (no data is sent)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("10.255.255.255", 1))
            return s.getsockname()[0]
    except Exception:
        return "127.0.0.1"


if __name__ == "__main__":
    if INGEST_KEY:
        threading.Thread(target=_sender, daemon=True).start()
        connector = f"ON  -> sending login events to {SENTINEL_URL}/ingest/stream"
    else:
        connector = "OFF -> INGEST_API_KEY not found in sentinelai/.env"
    print("=" * 64)
    print(" TripNest Travels (demo site)")
    print(f" On this Mac      : http://localhost:{SITE_PORT}")
    print(f" From attacker PC : http://{lan_ip()}:{SITE_PORT}")
    print(f" Connector        : {connector}")
    print("=" * 64)
    # 0.0.0.0 = accept connections from other computers on the same network.
    uvicorn.run(app, host="0.0.0.0", port=SITE_PORT, log_level="info")
