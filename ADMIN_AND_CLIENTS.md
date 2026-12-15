# SentinelAI — Admin panel and one SentinelAI per client

Two features that work together:

1. **Admin panel** (`/admin`): who may use one SentinelAI installation.
2. **One SentinelAI per client** ("silo" model): each client organisation gets
   its own complete, separate copy, with its own database, keys and addresses.

---

## 1. Admin panel

### Roles

| Role | Can do |
|---|---|
| **Administrator** | Everything an analyst can, plus the Admin page: add colleagues, change roles, disable/enable accounts, reset passwords, read the activity record |
| **Analyst** | Dashboard, Upload, Live, Incidents, Integrity, PDF report |

### Rules (all enforced by the server, not only hidden in the browser)

- **Registration is closed.** Only the very first account can register itself,
  and it becomes the administrator. After that, `/auth/register` returns 403 and
  the register page says "ask your administrator".
- Every `/admin/...` request checks the role in the database **on every request**
  (`require_admin`, `backend/auth.py`). An analyst gets **403**, and the attempt is
  recorded (at most once a minute per person).
- Accounts are **disabled, never deleted**, so the record stays complete.
- An admin **cannot disable or demote themselves**, and the **last active
  administrator can never be removed**, so nobody locks the installation out.
- **Disabling** an account or **resetting its password** ends that person's open
  sessions immediately, including an open Live page (checked every 60 s).
  A role change also takes effect on the very next request.
- Unknown fields such as `"is_admin": true` are rejected (422), so nobody can
  sneak in extra powers ("mass assignment").
- Every admin action goes into the `audit_events` table and the
  "Recent admin activity" list. **Passwords are never recorded.**

### Upgrading an existing database

Nothing to do. On start, `backend/migrations.py` adds the three new columns
(`role`, `is_active`, `session_version`) with safe defaults. If accounts exist
but none is an administrator, the **oldest account** (lowest id) becomes the
administrator, and this is written to the activity record. Logs, alerts and the
integrity ledger are not touched. Tested on SQLite and PostgreSQL 16.

### Locked out? Server console tools

Anyone who can run commands on the server (not the website) can use:

```
cd backend
python manage_users.py list
python manage_users.py reset-password someone@company.com
python manage_users.py make-admin someone@company.com
python manage_users.py create-admin
```

Passwords are typed hidden and never printed. Inside Docker, prefix the command
with `docker compose -p <project> --env-file <file> exec backend`.

### Demo script for the faculty

1. Sign in as the administrator → the **Admin** button appears in the top bar.
2. Add a colleague as **Analyst** (press **Generate** for a strong password).
3. Open a private window, sign in as that analyst → **no Admin button**.
4. In that window type `/admin` in the address bar → **"Administrators only"**.
5. Back in the admin window: the refused attempt is in **Recent admin activity**.
6. **Disable** the analyst → the analyst's window goes to the login page the
   next time it loads data (within a minute on the Live page), and signing in
   again says the account is disabled.

---

## 2. One SentinelAI per client (silo model)

### Why separate copies

The Live engine keeps its rolling window, recent alerts and login-attempt
counters in the server's memory, and the database has no "which client"
column. Sharing one copy between clients would mix their data. A separate copy
per client avoids that completely: separate database volume, separate
`SECRET_KEY` (a login token from one client is useless at another), separate
`INGEST_API_KEY`, separate ports and addresses.

### Add a client

```
python3 scripts/new_client.py citydental
```

This writes only two private, git-ignored files and prints the exact next steps:

| File | What it holds |
|---|---|
| `clients/citydental.env` | project name, ports, addresses, and freshly generated secrets (file permission 600) |
| `clients/citydental.caddy` | the client's two HTTPS names for Caddy |

Then, as printed by the script:

1. Add the two names to `/etc/hosts`.
2. `docker compose -p sentinel-citydental --env-file clients/citydental.env up -d --build`
3. `docker compose -p sentinel-citydental --env-file clients/citydental.env exec backend python manage_users.py create-admin`
   (do this first, so nobody else can claim the administrator account)
4. Restart `caddy run` (the `Caddyfile` imports `clients/*.caddy`).
5. Point the client's website connector at its backend port with its `INGEST_API_KEY`.

Open `https://citydental.sentinelai.internal`. Use `--no-caddy` for plain
`http://localhost:<port>` addresses instead.

### Facts checked

- Each Compose project name gets its own containers, network and volume
  (for example `sentinel-citydental_sentinel_db_data`). Verified with
  `docker compose config`: no value from the main `.env` leaks into a client.
- Ports are published on `127.0.0.1` only. Docker's default publishes to every
  network address, which other devices on the same Wi-Fi could reach.
- `NEXT_PUBLIC_API_URL` is baked into the frontend at build time, so each client
  gets its own frontend image (`--build`).
- Compose refuses to start if `SECRET_KEY` or `POSTGRES_PASSWORD` is missing.

### Limits (say these openly)

- Each client copy uses memory (database + Python with scikit-learn/SHAP +
  Next.js). On an 8 GB laptop, plan on about two copies at once (estimate, not
  measured).
- Live-engine memory (rolling window, recent alerts) resets when that client's
  backend restarts.
- Updates must be rolled out to each client copy (`up -d --build` per client).
- There is no central "provider console" across all clients yet.
- An admin-set password is given to the colleague in person; there is no email
  invitation or self-service "forgot password".
