#!/usr/bin/env python3
# new_client.py
# =============================================================================
# Prepare a separate SentinelAI for one new client ("silo" model).
#
# Every client gets its OWN copy of SentinelAI: its own database, its own
# login secret, its own live-ingest key, its own ports and web addresses.
# Nothing is shared, so one client can never see another client's logs,
# alerts or accounts, and a problem in one copy cannot leak into another.
#
#   python scripts/new_client.py tripnest
#   python scripts/new_client.py citydental --no-caddy
#
# This script only WRITES TWO FILES and prints the next steps. It does not
# start, stop or delete anything:
#   clients/<name>.env    the client's settings and secrets (git-ignored,
#                         readable only by you)
#   clients/<name>.caddy  its two HTTPS addresses for Caddy (git-ignored)
#
# Secrets are made with Python's `secrets` module (cryptographically strong)
# and are never printed on screen, so they cannot end up in a screenshot or
# a terminal log.
# =============================================================================

import argparse
import os
import re
import secrets
import socket
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CLIENTS = ROOT / "clients"

NAME_RULE = re.compile(r"^[a-z][a-z0-9-]{1,30}$")
FIRST_BACKEND_PORT = 8100
FIRST_FRONTEND_PORT = 3100
DOMAIN = "sentinelai.internal"   # .internal is reserved for private use (ICANN)


def used_ports() -> set:
    """Ports already given to other clients (read from clients/*.env)."""
    ports = set()
    for env_file in CLIENTS.glob("*.env"):
        for line in env_file.read_text().splitlines():
            key, _, value = line.partition("=")
            if key in ("BACKEND_PORT", "FRONTEND_PORT") and value.strip().isdigit():
                ports.add(int(value))
    return ports


def port_is_free(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.bind(("127.0.0.1", port))
            return True
        except OSError:
            return False


def pick_ports() -> tuple:
    taken = used_ports()
    for i in range(0, 500):
        backend, frontend = FIRST_BACKEND_PORT + i, FIRST_FRONTEND_PORT + i
        if backend in taken or frontend in taken:
            continue
        if port_is_free(backend) and port_is_free(frontend):
            return backend, frontend
    sys.exit("Could not find two free ports. Stop some programs and try again.")


def main() -> None:
    parser = argparse.ArgumentParser(description="Prepare a separate SentinelAI for one client.")
    parser.add_argument("name", help="short name: lowercase letters, digits and dashes, e.g. tripnest")
    parser.add_argument("--no-caddy", action="store_true",
                        help="use plain http://localhost:<port> addresses instead of HTTPS names")
    args = parser.parse_args()

    name = args.name.strip().lower()
    if not NAME_RULE.match(name):
        sys.exit("Name must start with a letter and use only a-z, 0-9 and '-' (2 to 31 characters).")

    CLIENTS.mkdir(exist_ok=True)
    env_path = CLIENTS / f"{name}.env"
    caddy_path = CLIENTS / f"{name}.caddy"
    if env_path.exists():
        sys.exit(f"{env_path.relative_to(ROOT)} already exists. Nothing was changed "
                 "(this protects that client's secrets and database password).")

    backend_port, frontend_port = pick_ports()
    project = f"sentinel-{name}"
    site = f"{name}.{DOMAIN}"
    api = f"api.{name}.{DOMAIN}"

    if args.no_caddy:
        api_url = f"http://localhost:{backend_port}"
        origins = f"http://localhost:{frontend_port}"
    else:
        api_url = f"https://{api}"
        origins = f"https://{site},http://localhost:{frontend_port}"

    env_text = "\n".join([
        f"# SentinelAI for client: {name}",
        "# Made by scripts/new_client.py. SECRET -- never commit, never share.",
        "# Changing POSTGRES_PASSWORD later does NOT change the existing database.",
        f"COMPOSE_PROJECT_NAME={project}",
        "BIND_IP=127.0.0.1",
        f"BACKEND_PORT={backend_port}",
        f"FRONTEND_PORT={frontend_port}",
        f"NEXT_PUBLIC_API_URL={api_url}",
        f"ALLOWED_ORIGINS={origins}",
        f"SECRET_KEY={secrets.token_urlsafe(64)}",
        f"INGEST_API_KEY={secrets.token_urlsafe(48)}",
        # hex only: safe inside the database address (no @ : / characters)
        f"POSTGRES_PASSWORD={secrets.token_hex(24)}",
        "",
    ])

    # Create the file readable and writable by you only (permissions 600)
    # BEFORE any secret is written into it.
    fd = os.open(env_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(env_text)

    if not args.no_caddy:
        caddy_path.write_text(
            f"# SentinelAI for client: {name} (made by scripts/new_client.py)\n"
            f"{site} {{\n\tbind 127.0.0.1 [::1]\n\ttls internal\n"
            f"\treverse_proxy localhost:{frontend_port}\n}}\n\n"
            f"{api} {{\n\tbind 127.0.0.1 [::1]\n\ttls internal\n"
            f"\treverse_proxy localhost:{backend_port}\n}}\n"
        )

    env_rel = env_path.relative_to(ROOT)
    compose = f"docker compose -p {project} --env-file {env_rel}"
    open_url = f"https://{site}" if not args.no_caddy else f"http://localhost:{frontend_port}"

    print(f"""
Client "{name}" is ready to start.
  Settings and secrets : {env_rel}   (private, git-ignored)
  Dashboard address    : {open_url}
  Backend port         : {backend_port}   Frontend port: {frontend_port}

Next steps (run them from the sentinelai folder):
""")
    step = 1
    if not args.no_caddy:
        print(f"""  {step}. Teach this computer the two new names (asks for your Mac password):
       sudo sh -c 'echo "127.0.0.1 {site} {api}" >> /etc/hosts'
""")
        step += 1
    print(f"""  {step}. Start this client's SentinelAI (first time takes a few minutes):
       {compose} up -d --build
""")
    step += 1
    print(f"""  {step}. Create the client's administrator yourself, before anyone else can:
       {compose} exec backend python manage_users.py create-admin
""")
    step += 1
    if not args.no_caddy:
        print(f"""  {step}. Restart Caddy so it learns the new addresses (Ctrl+C, then):
       caddy run
""")
        step += 1
    print(f"""  {step}. Connect the client's website: it sends login events to
       http://localhost:{backend_port}/ingest/stream with the header X-API-Key set
       to INGEST_API_KEY from {env_rel}. For the TripNest demo site:
       INGEST_API_KEY=$(grep '^INGEST_API_KEY=' {env_rel} | cut -d= -f2-) \\
       SENTINEL_URL=http://localhost:{backend_port} backend/.venv/bin/python demo-site/app.py

Stop it:    {compose} down
Remove it:  {compose} down -v    (DELETES this client's database for ever)
""")


if __name__ == "__main__":
    main()
