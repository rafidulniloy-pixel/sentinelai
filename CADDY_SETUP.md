# SentinelAI — Professional Demo Setup with Caddy

This makes the project open at **`https://sentinelai.internal`** (with a padlock)
instead of `http://localhost:3000`. Everything still runs on your own computer.

| Address | What it is |
|---|---|
| `https://sentinelai.internal` | Dashboard (Next.js, port 3000) |
| `https://api.sentinelai.internal` | Backend API (FastAPI, port 8000) — used in the background |
| `https://tripnest.internal` | TripNest demo victim site (port 8080) |

**How it works (one line):** Caddy is a *reverse proxy* — it sits in front of our
three servers, gives each one a name, and adds HTTPS using its own local certificate
authority. The `.internal` ending is reserved by ICANN for private use, so these
names never clash with a real website.

> Daily coding (`npm run dev`) is **not** affected. It still uses `localhost`.
> Caddy is only needed for the demo build.

---

## One-time setup

### Mac

1. Install Caddy (needs Homebrew):
   ```
   brew install caddy
   ```
2. Teach your Mac the three names (asks for your Mac password):
   ```
   sudo sh -c 'echo "127.0.0.1 sentinelai.internal api.sentinelai.internal tripnest.internal" >> /etc/hosts'
   ```
3. Create the file `frontend/.env.production.local` with this one line
   (this file is never committed to git):
   ```
   NEXT_PUBLIC_API_URL=https://api.sentinelai.internal
   ```

### Windows

1. Install Caddy with **one** of these (in a terminal opened as Administrator):
   ```
   choco install caddy
   ```
   or
   ```
   scoop install caddy
   ```
2. Open **Notepad as Administrator** → File → Open →
   `C:\Windows\System32\drivers\etc\hosts` (choose "All files") → add this line at the
   bottom → Save:
   ```
   127.0.0.1 sentinelai.internal api.sentinelai.internal tripnest.internal
   ```
3. Create the file `frontend\.env.production.local` with this one line:
   ```
   NEXT_PUBLIC_API_URL=https://api.sentinelai.internal
   ```

---

## Every time you demo (4 terminals)

1. **Backend** — start it the way you normally do (port 8000).
2. **Frontend** — demo build, not dev mode:
   ```
   cd frontend
   npm run build
   npm start
   ```
3. **TripNest demo site** (from the `sentinelai` folder):
   - Mac: `backend/.venv/bin/python demo-site/app.py`
   - Windows: `backend\.venv\Scripts\python demo-site\app.py`
4. **Caddy** (from the `sentinelai` folder, where the `Caddyfile` is):
   ```
   caddy run
   ```
   The **first time**, Caddy asks for your password to install its certificate
   ("Caddy Local Authority"). This is normal and happens once.

Then open Chrome and type the **full** address:
```
https://sentinelai.internal
```
Bookmark it. (If you type only `sentinelai.internal`, Chrome may do a Google search.)

**Live attack:** unchanged. On the attacker PC run
`python attack.py demo --target http://<Mac-IP>:8080` — `app.py` prints the right
address when it starts. Put both laptops on a **phone hotspot** (campus Wi-Fi often
blocks laptop-to-laptop traffic).

---

## If something goes wrong

| Problem | Fix |
|---|---|
| No padlock / "Not secure" | Stop Caddy, run `caddy trust`, start `caddy run` again, restart Chrome |
| `permission denied` on port 443 or 80 | Mac: `sudo caddy run` (then `sudo caddy trust` once). Windows: run the terminal as Administrator |
| Dashboard opens but login fails | Did you create `frontend/.env.production.local` **before** `npm run build`? Rebuild after creating it |
| Page says "site can't be reached" | Is the hosts line added? Are all 4 terminals running? |
| Registration rejects the email | Use a normal email (e.g. `@gmail.com`). Emails ending in reserved names like `.internal` are rejected on purpose |

## Security notes

- The `Caddyfile` uses `bind 127.0.0.1 [::1]`, so these HTTPS names work **only on
  your own computer**. Nobody else on the hotspot can open your dashboard.
- Allowed browser origins come from `ALLOWED_ORIGINS` (default:
  `http://localhost:3000,https://sentinelai.internal`). Other websites are blocked.
- This is a **local deployment**. If asked, say: "local deployment behind an HTTPS
  reverse proxy with a private domain" — not "hosted online".

## Adding another client

Each client gets its own SentinelAI and its own two HTTPS names
(`<client>.sentinelai.internal` and `api.<client>.sentinelai.internal`).
Run `python3 scripts/new_client.py <client>`; it writes `clients/<client>.caddy`,
which the `Caddyfile` imports automatically. Full steps: `ADMIN_AND_CLIENTS.md`.
