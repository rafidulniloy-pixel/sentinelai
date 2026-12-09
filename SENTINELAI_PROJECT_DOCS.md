# SentinelAI — Complete System & Codebase Documentation

> **Status of this document.** Every statement below was verified by reading the
> actual source files in this repository, not from memory or from earlier
> summaries. Where a module does not work, that is stated plainly rather than
> described as if it did.
>
> **Generated:** December 2026 · **Last updated:** 10 December 2026 — security and
> correctness pass, summarised in §8.8 · **Covers:** CSE 499A (complete) + CSE 499B (in progress)
>
> **For AI assistants:** read §8.6 first. It tells you what is live, what is dead
> code, and which lines must not be changed without reading the evidence behind
> them.

---

## 1. Project Overview & Core Architecture

### 1.1 What SentinelAI is

SentinelAI is a **log analysis and incident reporting platform**. It reads
security log files, detects attacks in them, scores how dangerous each finding
is, explains each finding in plain English, maps it to the MITRE ATT&CK
framework, records it in a tamper-evident ledger, groups related alerts into
incidents, and exports a professional PDF report.

| It is | It is not |
|---|---|
| Something logs are sent **to** | Something traffic passes **through** |
| An analysis, explanation and reporting tool | A firewall, WAF or IPS |
| Batch analysis + near-real-time streaming | An inline blocker |

**It cannot break a customer's website and cannot stop an attack in progress.**
The worst case of installing SentinelAI is that it reports nothing useful.

### 1.2 The core problem

Two problems, both documented in 2026 literature:

1. **Alert volume.** On the AIT dataset used for evaluation in this project,
   Wazuh's default rules produced **11,686 alerts** during a single multi-stage
   break-in. The failure was not detection — the two alerts that mattered were
   indistinguishable from eleven thousand others.
2. **Expertise.** Five of the eight detectors produce output a security engineer
   can read. The target user does not have one. The explanation layer exists to
   close that gap.

### 1.3 Target user

Organisations that **generate security logs but employ nobody who can read
them** — small businesses, schools, clinics and NGOs with an IT generalist but
no security engineer.

### 1.4 High-level system architecture

```
                         ┌──────────────────────────────────────┐
                         │          FRONTEND (Next.js)          │
                         │  /          login                    │
                         │  /register  account creation         │
                         │  /dashboard batch alerts + charts    │
                         │  /upload    file ingestion           │
                         │  /live      WebSocket alert feed     │
                         │  /integrity hash-chain verification  │
                         └───────────────┬──────────────────────┘
                                         │ HTTP + WebSocket (JWT in header)
                                         ▼
    ╔════════════════════════════════════════════════════════════════════╗
    ║                      BACKEND (FastAPI, main.py)                    ║
    ╠════════════════════════════════════════════════════════════════════╣
    ║                                                                    ║
    ║   PATH A — BATCH (499A, the proven path)                           ║
    ║                                                                    ║
    ║   file ──► parsers.py ──► log_entries table                        ║
    ║            CSV/JSON/Apache    (normalised 8-field schema)          ║
    ║                                     │                              ║
    ║                                     ▼                              ║
    ║                            detection.py  (7 rule detectors)        ║
    ║                                     │  writes Alert rows           ║
    ║                                     ▼                              ║
    ║                            ai_engine.py                            ║
    ║                            ├─ per-IP feature build (6 features)    ║
    ║                            ├─ IsolationForest anomaly score        ║
    ║                            ├─ SHAP attribution                     ║
    ║                            └─ ESCALATION-ONLY fusion: max(...)     ║
    ║                                     │                              ║
    ║                     ┌───────────────┼───────────────┐              ║
    ║                     ▼               ▼               ▼              ║
    ║               explain.py       report.py       ledger.py           ║
    ║            plain English +    PDF incident    SHA-256 hash         ║
    ║            MITRE ATT&CK         report         chain + seals       ║
    ║                     │                                              ║
    ║                     ▼                                              ║
    ║               incidents.py ──► eval/correlate.py                   ║
    ║               groups alerts sharing an actor into ONE incident     ║
    ║                                                                    ║
    ║   PATH B — STREAM (499B, live.py — deliberately separate)          ║
    ║                                                                    ║
    ║   POST /ingest/stream ──► RollingWindow (3600s, in memory)         ║
    ║                                 │                                  ║
    ║                                 ▼                                  ║
    ║                        detect_window()  (6 window detectors)       ║
    ║                                 │                                  ║
    ║                                 ▼                                  ║
    ║                        _dedup()  one alert per (attack, subject)   ║
    ║                                 │  per 600s                        ║
    ║                                 ▼                                  ║
    ║                        WebSocket broadcast ──► /ws/live            ║
    ╚════════════════════════════════════════════════════════════════════╝
                                         │
                                         ▼
                        SQLite (local) or PostgreSQL (Docker)
                        users · log_entries · alerts · ledger_entries
```

**The two paths never touch each other.** `live.py` keeps its own copy of the
thresholds and its own in-memory window, so a bug in streaming cannot break the
working 499A batch system. This duplication is deliberate and documented in the
file's own header.

### 1.5 End-to-end workflow

**Batch path (the demo path):**

1. User registers at `/register` → `POST /auth/register` → bcrypt hash stored
2. User logs in → `POST /auth/login` → JWT returned, stored in `localStorage`
3. User uploads a file at `/upload` → `POST /logs/upload`
4. `parsers.parse_log_file()` dispatches on file extension, normalises every row
5. Rows are inserted as `LogEntry` records
6. User clicks **Run detection** → `POST /detect`
7. `detection.run_all()` **deletes all existing alerts**, then runs 7 detectors
8. `ai_engine.run_ai()` builds per-IP features, scores with Isolation Forest,
   fuses escalation-only, and adds AI-only alerts for unmatched anomalies
9. `GET /alerts` returns every alert with an explanation generated **on read**
10. User clicks **Download report** → `GET /reports/pdf` → reportlab PDF
11. Optionally `POST /integrity/sync` chains the alerts into the ledger

**Stream path:**

1. An agent or replay tool POSTs batches to `/ingest/stream`
2. Each event enters the `RollingWindow` and detection runs **per event**
3. Surviving alerts are deduplicated and broadcast over `/ws/live`
4. The `/live` page prepends them to a feed in real time

---

## 2. Tech Stack & Dependencies

### 2.1 Backend

| Component | Choice | Why |
|---|---|---|
| Framework | FastAPI | Async support, automatic OpenAPI docs at `/docs`, Pydantic validation built in |
| Server | Uvicorn (`uvicorn[standard]>=0.32`) | ASGI server; `[standard]` pulls in the WebSocket implementation `live.py` needs |
| Validation | Pydantic v2 (`pydantic[email]>=2.9`) | `schemas.py` uses `EmailStr`, which requires the `[email]` extra — omitting it crashes the app at import |
| ORM | SQLAlchemy ≥2.0 | Database-agnostic, so one codebase runs on SQLite and PostgreSQL |
| Database | SQLite (local) / PostgreSQL 16 (Docker) | Zero-setup locally; real database in the container |
| Postgres driver | `psycopg2-binary>=2.9` | Binary wheel avoids needing `libpq` headers at build time |
| File uploads | `python-multipart>=0.0.12` | FastAPI requires it for `UploadFile` |
| Passwords | `bcrypt>=4.2` | Deliberately slow hash with per-password salt |
| Tokens | `PyJWT>=2.9` | HS256, 60-minute expiry, `HTTPBearer` dependency |
| ML | `scikit-learn>=1.5` — `IsolationForest` | **Unsupervised**: needs no labelled attack data, which real deployments do not have |
| Explainability | `shap>=0.46` — `TreeExplainer` | Names *which* features drove an anomaly score |
| Numerics | `numpy>=1.26` | Feature matrices |
| Data | `pandas>=2.2` | Used only by `evaluate_benchmark.py` / `diagnose_benchmark.py` |
| PDF | `reportlab>=4.2` | `platypus` flowables; builds in memory via `io.BytesIO` |
| Hashing | `hashlib` (stdlib) | SHA-256 for the ledger chain |

### 2.2 Frontend

| Component | Version | Notes |
|---|---|---|
| Next.js | 16.2.11 | App Router |
| React | 19.2.4 | |
| Language | **JavaScript** | Not TypeScript |
| Styling | **Plain CSS** | `globals.css` + per-page CSS. **Not Tailwind**, despite the README |
| Charts | `chart.js` ^4.5.1 + `react-chartjs-2` ^5.3.1 | Doughnut + horizontal bar |
| Linting | ESLint ^9 + `eslint-config-next` | |

### 2.3 Deployment

| Component | Image |
|---|---|
| Database | `postgres:16-alpine` |
| Backend | `python:3.13-slim` |
| Frontend | `node:22-slim` (multi-stage build) |

### 2.4 Planned but NOT used — state these in the report

| Planned (README / CO1) | Reality | Reason |
|---|---|---|
| Tailwind CSS | Plain CSS | Custom biometric/circuit theme was easier hand-written |
| Redis | Not used | Unnecessary at current scale |
| XGBoost | Not used | Requires labelled data; Isolation Forest chosen deliberately |
| PostgreSQL | **Now delivered** via Docker | Was SQLite-only until the containerisation work |

---

## 3. Project Directory Structure

```
sentinelai/
├── README.md                     Week-1 skeleton README (now OUT OF DATE — see §8.5)
├── .gitignore                    fixed 5 Dec 2026 (*.db, *.backup) — see §8.4
├── .gitattributes
├── .env                          SECRET_KEY, POSTGRES_PASSWORD, INGEST_API_KEY (git-ignored ✅)
├── docker-compose.yml            3 services: db, backend, frontend
│
├── backend/
│   ├── Dockerfile                python:3.13-slim, non-root user
│   ├── .dockerignore
│   ├── requirements.txt          15 pinned dependencies
│   ├── README.md                 backend run instructions
│   ├── package.json              ⚠ STRAY — frontend deps in the backend folder
│   ├── package-lock.json         ⚠ STRAY
│   │
│   │  ── LIVE CORE (wired into main.py) ──
│   ├── main.py             271 l  FastAPI app, 11 endpoints, 3 routers
│   ├── database.py          31 l  engine / SessionLocal / Base / get_db
│   ├── models.py            47 l  User, LogEntry, Alert
│   ├── schemas.py           34 l  UserCreate, UserOut, LoginRequest, Token
│   ├── auth.py              91 l  bcrypt, JWT, get_current_user
│   ├── parsers.py          270 l  CSV / JSON / Apache parsers + dispatcher
│   ├── detection.py        270 l  7 rule detectors + run_all()
│   ├── ai_engine.py        185 l  IsolationForest + SHAP + escalation fusion
│   ├── explain.py          218 l  MITRE_MAP, ATTACK_KNOWLEDGE, explanations
│   ├── report.py           303 l  reportlab PDF incident report
│   ├── live.py             538 l  streaming detection + WebSocket (499B)
│   ├── ledger.py           396 l  tamper-evident SHA-256 hash chain (499B)
│   ├── incidents.py        207 l  incident correlation API (499B)
│   │
│   │  ── STANDALONE / NOT WIRED IN ──
│   ├── live_detection.py   236 l  ❌ BROKEN — cannot import (see §4.14)
│   ├── log_collector.py    331 l  🟡 unwired, schema mismatch
│   ├── alert_manager.py    337 l  🟡 unwired, queries a column that doesn't exist
│   ├── detection_config.py 285 l  🟡 unwired, thresholds disagree with detection.py
│   ├── load_test.py        415 l  🟡 standalone attack simulator
│   ├── nlp_log_analyzer.py 405 l  🟡 standalone regex/BERT intent classifier
│   ├── nlp_enhanced_detection.py 441 l  🟡 standalone
│   ├── nlp_training.py     409 l  🟡 standalone BERT fine-tuning helpers
│   │
│   │  ── RESEARCH SCRIPTS ──
│   ├── evaluate_benchmark.py 214 l  CIC-IDS2017 evaluation
│   ├── diagnose_benchmark.py  54 l  diagnostic for the TP=0 result
│   ├── benchmark_results.md   39 l  saved benchmark output
│   │
│   │  ── DATA (git-ignored) ──
│   ├── sentinelai.db              local only, git-ignored (untracked 5 Dec 2026)
│   ├── Tuesday-WorkingHours.pcap_ISCX.csv   129 MB, ignored ✅
│   ├── sample_cicids2017_tuesday.csv
│   ├── auth.py.backup             local only, git-ignored (untracked 5 Dec 2026)
│   └── database.py.backup         local only, git-ignored (untracked 5 Dec 2026)
│
├── eval/                          Evaluation harness on the AIT dataset
│   ├── ait_loader.py       428 l  AIT logs → events.jsonl with ground truth
│   ├── detectors.py        340 l  4 shipping + 1 rejected detector
│   ├── correlate.py        383 l  PURE FUNCTION — shared with backend/incidents.py
│   ├── score.py            366 l  event-level + stage-level scoring
│   ├── wazuh_compare.py    216 l  comparison against published Wazuh alerts
│   ├── events.jsonl               generated, git-ignored
│   └── results/baseline.json 84 l measured results
│
└── frontend/
    ├── Dockerfile                 node:22-slim, 2-stage build
    ├── .dockerignore
    ├── package.json
    ├── next.config.mjs            empty config
    ├── jsconfig.json              "@/*" path alias
    ├── eslint.config.mjs
    ├── AGENTS.md / CLAUDE.md      AI assistant notes
    ├── public/                    5 SVG assets (Next.js defaults)
    └── app/
        ├── layout.js       19 l   root layout, renders CircuitBackground once
        ├── globals.css    170 l   theme variables + shared component CSS
        ├── page.module.css 142 l
        ├── page.js        122 l   login + animated fingerprint SVG
        ├── register/page.js 170 l register + auto-login
        ├── dashboard/page.js 331 l KPIs, charts, filters, explanations
        ├── upload/page.js  138 l  file picker + FormData upload
        ├── live/page.js    462 l  WebSocket feed + demo fallback
        ├── live/live.css   615 l
        ├── integrity/page.js 415 l hash-chain UI with sweep animation
        ├── integrity/integrity.css 471 l
        ├── incidents/page.js 289 l alert → incident grouping + timelines (Dec 2026)
        ├── incidents/incidents.css 398 l
        ├── NavBar.js        93 l  5 nav links + logout
        ├── AlertCharts.js  112 l  doughnut + bar
        └── CircuitBackground.js 158 l decorative SVG
```

---

## 4. Exhaustive File-by-File Code Breakdown

### 4.1 `backend/main.py` — 271 lines

**Primary responsibility.** The FastAPI application object, CORS configuration,
all 11 core endpoints, and registration of the three 499B routers.

**Detailed implementation.**

- `Base.metadata.create_all(bind=engine)` on line 36 creates tables at import.
- `app = FastAPI(title="SentinelAI API", version="1.0.0")`
- `CORSMiddleware` with `allow_origins=["http://localhost:3000"]` — **hard-coded**,
  so a deployed frontend on another origin would be blocked.

| Function | Route | Auth | Behaviour |
|---|---|---|---|
| `read_root()` | `GET /` | — | Returns `{status, project, message}` |
| `health_check()` | `GET /health` | — | Returns `{"status": "healthy"}` |
| `register()` | `POST /auth/register` | — | Rejects duplicate email with 400; stores `hash_password(...)`; returns `UserOut` with 201 |
| `login()` | `POST /auth/login` | — | `verify_password` then `create_access_token(user.id)`; 401 on failure |
| `get_me()` | `GET /auth/me` | ✅ | Returns the current user |
| `upload_logs()` | `POST /logs/upload` | ✅ | Reads bytes, `.decode("utf-8", errors="ignore")`, calls `parsers.parse_log_file`, inserts each row, returns `{format_detected, rows_saved, rows_skipped}` |
| `count_logs()` | `GET /logs/count` | ✅ | Returns `{total_log_entries}` |
| `run_detection()` | `POST /detect` | ✅ | `detection.run_all(db)` then `ai_engine.run_ai(db)` |
| `list_alerts()` | `GET /alerts` | ✅ | Orders by `risk_score desc`, includes `detected_at`, attaches `explain.generate_explanation(a)` per alert |
| `explain_alert()` | `GET /alerts/{alert_id}/explain` | ✅ | 404 if not found |
| `download_report()` | `GET /reports/pdf` | ✅ | 404 if no alerts; returns `Response` with `Content-Disposition: attachment` |

**Router registration (lines 254–261), placed at the bottom of the file:**

```python
from live import router as live_router
app.include_router(live_router)
from ledger import router as ledger_router
app.include_router(ledger_router)
from incidents import router as incidents_router
app.include_router(incidents_router)
```

> ⚠ **Known consequence.** Because `create_all()` runs at line 36 but `ledger`
> is imported at line 257, `LedgerEntry` did not exist when `create_all()` ran.
> `ledger.py` works around this by calling `create_all()` for its own table —
> see §4.13.

**Inputs/outputs/dependencies.** Imports `ai_engine`, `detection`, `explain`,
`models`, `parsers`, `report`, `schemas`, `database`, `auth`, plus the three
routers. Everything in the batch path flows through this file.

**Security note.** Every route except `/`, `/health`, `/auth/register` and
`/auth/login` now requires a valid login token. `/logs/count`, `/alerts` and
`/alerts/{id}/explain` were unprotected until 5 December 2026 (§8.8).

---

### 4.2 `backend/database.py` — 31 lines

**Primary responsibility.** Creates the SQLAlchemy engine, session factory and
declarative base, and decides which database to use.

**Detailed implementation.**

```python
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./sentinelai.db")
```

- `connect_args = {"check_same_thread": False}` **only** when the URL starts with
  `sqlite` — PostgreSQL rejects that argument. SQLite otherwise refuses use from
  more than one thread, and FastAPI serves requests on a thread pool.
- `pool_pre_ping=True` — validates a pooled connection before handing it out, so
  a database restart does not leave dead connections that fail the next request.
- `SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)`
- `Base = declarative_base()`
- `get_db()` is a generator dependency with `try/finally` so the session closes
  even when an endpoint raises.

**This single `os.getenv` is what lets one codebase run on SQLite locally and
PostgreSQL in Docker.**

---

### 4.3 `backend/models.py` — 47 lines

**Primary responsibility.** Three SQLAlchemy ORM classes defining the schema.

| Class | Table | Columns |
|---|---|---|
| `User` | `users` | `id` PK, `full_name`, `email` (unique, indexed), `password_hash`, `created_at` (server default) |
| `LogEntry` | `log_entries` | `id` PK, `event_time` (indexed, NOT NULL), `source_ip` (indexed, NOT NULL), `username` (indexed), `event_type` (indexed, NOT NULL), `status`, `port` (Integer), `country`, `password_sig`, `uploaded_at` |
| `Alert` | `alerts` | `id` PK, `attack_type` (indexed, NOT NULL), `source_ip` (indexed), `username`, `risk_level` NOT NULL, `risk_score` Integer NOT NULL, `evidence`, `recommendation`, `detected_at` (log time of the attack's first event — not the time detection ran; see §8.8) |

> ⚠ **There is no `user_id` column on `LogEntry` or `Alert`.** This has two
> consequences: (a) there is **no multi-tenancy** — all users share one pool of
> logs and alerts; (b) `live_detection.py` and `alert_manager.py` both reference
> `user_id` and therefore cannot work against this schema.

---

### 4.4 `backend/schemas.py` — 34 lines

**Primary responsibility.** Pydantic request/response contracts.

| Model | Fields |
|---|---|
| `UserCreate` | `full_name: str`, `email: EmailStr`, `password: str` |
| `UserOut` | `id`, `full_name`, `email`, `created_at` — **no password**; `Config.from_attributes = True` so it reads ORM objects |
| `LoginRequest` | `email: EmailStr`, `password: str` |
| `Token` | `access_token: str`, `token_type: str = "bearer"` |

**`EmailStr` is the reason `requirements.txt` must say `pydantic[email]`.**
Without the extra, the app fails at import with
`ImportError: email-validator is not installed`.

---

### 4.5 `backend/auth.py` — 91 lines

**Primary responsibility.** Password hashing, JWT issuance, and the
authentication dependency.

| Function | Behaviour |
|---|---|
| `hash_password(password)` | `bcrypt.hashpw(..., bcrypt.gensalt())` → str |
| `verify_password(password, hash)` | `bcrypt.checkpw(...)` → bool |
| `create_access_token(user_id)` | Payload `{"sub": str(user_id), "exp": now + N minutes}`, HS256 |
| `get_current_user(credentials, db)` | Decodes the bearer token, loads the user, raises 401 on any failure |

**Configuration (environment-driven):**

```python
load_dotenv(<project root>/.env, override=False)   # real env vars (Docker) win
SECRET_KEY = (os.getenv("SECRET_KEY") or "").strip()
if len(SECRET_KEY) < 32:                            # missing, empty or too short
    warnings.warn(...)                              # loud warning in the terminal
    SECRET_KEY = secrets.token_urlsafe(64)          # random, per process
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "60"))
```

> **Fail-safe, never fail-open.** Until December 2026 the code fell back to a
> hard-coded key that is visible on GitHub, and nothing loaded `.env` for local
> runs, so local servers signed tokens with the public key (anyone could forge a
> login). Now there is no hard-coded key: if none is configured, a random one is
> generated, which at worst logs everyone out on restart.

`bearer_scheme = HTTPBearer()` drives the **Authorize** button in `/docs`.

> The `except Exception` in `get_current_user` is deliberately broad: expired,
> malformed and forged tokens all produce the same 401, which avoids leaking
> which one it was.

---

### 4.6 `backend/parsers.py` — 270 lines

**Primary responsibility.** Convert three file formats into one normalised
schema so the detection engine never cares where data came from.

**Helpers**

- `_clean(value)` — strips, returns `None` for empty strings so the database
  stores NULL rather than `""`.
- `_parse_time(value)` — tries `datetime.fromisoformat` first, then four formats:
  `%Y-%m-%dT%H:%M:%S`, `%Y-%m-%d %H:%M:%S`, `%d/%b/%Y:%H:%M:%S %z` (Apache),
  `%d/%m/%Y %H:%M:%S`. Strips tzinfo because the column is naive. Raises
  `ValueError` if nothing matches.

**`parse_csv(text)`** — `csv.DictReader`. Requires at least
`{event_time, source_ip, event_type}` or raises `ValueError`. Each row is wrapped
in `try/except`; a failure increments `skipped` rather than aborting the upload.

**`parse_json(text)`** — supports two shapes: a JSON array (`[...]`) and JSON
Lines (one object per line). Accepts alternative field names:
`event_time | timestamp | time`, `source_ip | ip | client_ip`,
`username | user`, `event_type | event`.

**`parse_apache(text)`** — regex `APACHE_PATTERN` captures ip, ident, user,
time, method, path, status. HTTP status is mapped to an event type:

| HTTP status | `event_type` |
|---|---|
| 401, 403 | `login_failed` |
| 200 on a path containing login/signin/auth/admin | `login_success` |
| anything else | `connection` |

> **Design decision worth quoting in the report.** Apache logs have no username
> for form-based logins. The parser therefore uses
> `username = auth_user if auth_user not in ("-", "") else path` — the requested
> URL becomes the correlation key, because for a web server the thing being
> attacked *is* the URL (repeated 401s on `/admin`). `port` and `country` are set
> to `None`, which means **Port Scanning and Impossible Travel cannot fire on
> Apache logs**.

**`parse_log_file(filename, text)`** — dispatches on extension and returns
`(rows, skipped, format_name)`:

| Extension | Parser | `format_name` |
|---|---|---|
| `.csv` | `parse_csv` | `"CSV"` |
| `.json` `.jsonl` `.ndjson` | `parse_json` | `"JSON"` |
| `.log` `.txt` | `parse_apache` | `"Apache/Nginx access log"` |
| anything else | — | raises `ValueError` |

---

### 4.7 `backend/detection.py` — 270 lines

**Primary responsibility.** The rule engine: seven deterministic detectors.

**Thresholds (module constants, lines 22–36):**

```python
BRUTE_FORCE_FAILS  = 5     BRUTE_FORCE_WINDOW  = 60
STUFFING_USERS     = 5     STUFFING_WINDOW     = 600
SPRAY_USERS        = 5     SPRAY_WINDOW        = 600
TRAVEL_WINDOW      = 3600
PORTSCAN_PORTS     = 10    PORTSCAN_WINDOW     = 120
SUSPICIOUS_FAILS   = 3     SUSPICIOUS_WINDOW   = 900
OFFHOURS_START     = 0     OFFHOURS_END        = 5
```

**`_add_alert(db, attack_type, source_ip, username, risk_level, risk_score,
evidence, recommendation)`** — the single alert constructor.

| Function | Grouping key | Condition | Level / Score |
|---|---|---|---|
| `detect_brute_force` | `(source_ip, username)` | 5 consecutive failures span ≤ 60 s (sliding window over sorted times) | High / 92 |
| `detect_credential_stuffing` | `source_ip` | ≥5 distinct usernames, span ≤ 600 s, **`len(sigs) > 1`** | High / 85 |
| `detect_password_spraying` | `password_sig` | ≥5 distinct usernames sharing one signature, span ≤ 600 s | High / 82 |
| `detect_impossible_travel` | `username` | Consecutive successful logins, different `country`, gap ≤ 3600 s | High / 88 |
| `detect_port_scan` | `source_ip` | ≥10 distinct ports, span ≤ 120 s | Medium / 70 |
| `detect_suspicious_failed_logins` | `(source_ip, username)` | ≥3 failures in ≤900 s **and** brute force did not already fire | Medium / 45 |
| `detect_offhours_login` | `username` | Successful login with `0 <= hour < 5`, **one alert per account** | Low / 20 |

> **Stuffing vs spraying.** Identical log shape; told apart by `password_sig`.
> More than one signature → stuffing (a stolen credential list). Exactly one
> signature → spraying (one common password against many accounts).

**`run_all(db)`** — `db.query(models.Alert).delete()` first, then every detector,
then `db.commit()`. Returns a per-detector count plus `total_alerts` and
`logs_analyzed`.

> **Detection is idempotent.** Running it twice never duplicates alerts. It also
> means alerts are **ephemeral** — which is exactly why `ledger.py` keeps its own
> permanent table.

---

### 4.8 `backend/ai_engine.py` — 185 lines

**Primary responsibility.** Unsupervised anomaly detection, SHAP attribution,
and the escalation-only risk fusion.

**Constants:** `W_ANOMALY = 0.6`, `W_RULES = 0.4`, `AI_ONLY_THRESHOLD = 0.80`.

**`FEATURE_LABELS`** — the six features, in the exact order `_build_features`
produces them:

1. total events
2. failed logins
3. distinct accounts targeted
4. distinct ports touched
5. distinct countries
6. event rate per second

**`_build_features(logs)`** — groups by `source_ip`, computes one row per IP:
`[n_events, n_failed, n_users, n_ports, n_countries, n_events / span]` where
`span = max((last - first).total_seconds(), 1.0)` to avoid division by zero.

**`_compute_drivers(forest, X, ips)`** — wraps SHAP in `try/except`. For
Isolation Forest a **negative** SHAP value shortened the isolation path, i.e.
made the point look *more* anomalous, so the code sorts ascending and takes the
two most negative contributions. Returns `{}` on any failure — attribution is a
bonus, never a hard dependency.

**`run_ai(db)`**

1. Bails out with `{"skipped": ...}` if fewer than 10 logs or fewer than 5 IPs.
2. `IsolationForest(n_estimators=100, contamination="auto", random_state=42)`
3. `raw = -forest.score_samples(X)` then min–max normalised to 0–1
4. **The fusion, lines 141–144:**

```python
fused = max(
    alert.risk_score,
    round(100 * (W_ANOMALY * a + W_RULES * (alert.risk_score / 100))),
)
```

5. Appends `| AI anomaly score: X.XX` and, when available,
   `| AI drivers: ...` to `alert.evidence`
6. Any IP with anomaly ≥ 0.80 that matched **no** rule becomes an
   `"Anomalous Activity (AI)"` alert scored `round(100 * 0.6 * a)`

Returns `{ips_analyzed, alerts_updated_with_ai, ai_only_flags, shap_attribution}`.

> **The outer `max()` is the single most important line in the codebase.**
> Without it an Impossible Travel alert scored 88 by rule was fused *down* to 35,
> because the model looks at each IP independently and cannot see that one
> **user account** appeared in two countries. The CIC-IDS2017 benchmark later
> provided independent evidence for the same decision — see §5.3.

---

### 4.9 `backend/explain.py` — 218 lines

**Primary responsibility.** Convert a technical alert into plain language a
non-expert can act on. **Deterministic templates, not an LLM** — this is the
fallback promised in the CO1 risk analysis: offline, free, instant and
reproducible, which matters for an audit trail.

**`MITRE_MAP`** — seven entries, each `{id, name, tactic, url}`:

| Attack type | Technique | Tactic |
|---|---|---|
| Brute Force Attack | **T1110** | Credential Access |
| Credential Stuffing | **T1110.004** | Credential Access |
| Password Spraying | **T1110.003** | Credential Access |
| Impossible Travel | **T1078** | Initial Access / Persistence |
| Port Scanning | **T1046** | Discovery |
| Suspicious Failed Logins | **T1110** | Credential Access |
| Off-Hours Login | **T1078** | Initial Access / Persistence |

`"Anomalous Activity (AI)"` is **deliberately absent** — a statistical outlier is
not a catalogued adversary technique, so it carries no badge.

**`ATTACK_KNOWLEDGE`** — eight entries, each `{goal, danger, urgency}`.
Urgency values: `Immediate`, `High`, `Elevated`, `Review`, `Informational`,
`Investigate`.

**`NON_ADVERSARIAL = {"Off-Hours Login"}`** — findings in this set are phrased
*"A user appears to…"* rather than *"The attacker appears to be trying to…"*.
Someone working late is not an attacker.

**`_risk_reason(alert)`** — states the band (High 71–100 / Medium 31–70 /
Low 0–30) and what to do about it.

**`_ai_reason(alert)`** — parses the anomaly score back out of the evidence
string by splitting on `"AI anomaly score:"`. Three bands:

- ≥ 0.80 → "extremely unusual … rule engine and AI strongly agree"
- ≥ 0.50 → "noticeably different from normal traffic"
- < 0.50 → explicitly states **"this does not clear the alert"** and explains
  the escalation-only policy, citing impossible travel as the per-user anomaly a
  per-IP model cannot see

If `"AI drivers:"` is present it appends the named features.

**`generate_explanation(alert) -> dict`** — returns `headline`, `what`,
`why_risky`, `ai_view`, `action`, `urgency`, `mitre`.

> **Explanations are generated on read, never stored.** Changing the wording
> requires no database migration.

---

### 4.10 `backend/report.py` — 303 lines

**Primary responsibility.** Build the PDF incident report in memory and return
raw bytes.

**`build_pdf(alerts, total_logs) -> bytes`**

1. `io.BytesIO()` + `SimpleDocTemplate(pagesize=A4, margins 1.8cm)`
2. Seven `ParagraphStyle` objects: title, meta, h2, body, action (green
   `#1e8449`), mitre (purple `#5b3fa8`), cell/cellh
3. Counts High/Medium/Low, timestamps as `"%d %B %Y, %H:%M UTC"`
4. **Executive summary** naming the escalation-only policy explicitly
5. **Alert overview table** — columns `#`, Attack type, ATT&CK, Source IP,
   Account, Risk, Score; `repeatRows=1` so the header repeats across pages;
   per-row `TEXTCOLOR` on the Risk cell from `RISK_COLORS`
6. **Detailed findings** — evidence, MITRE line, recommended action per alert
7. **ATT&CK coverage table** — technique → count
8. Footer

**`from explain import MITRE_MAP`** — the mapping is imported, never duplicated,
so the dashboard and PDF can never disagree.

> ⚠ **reportlab gotcha.** `&` begins an XML entity inside a `Paragraph`. The
> header must be written `"ATT&amp;CK"` or it renders as `ATT&CK;`.

---

### 4.11 `backend/live.py` — 538 lines ✅ WIRED IN

**Primary responsibility.** Real-time streaming detection over a rolling
in-memory window, with deduplication and WebSocket broadcast.

**Thresholds** are copied from `detection.py` deliberately, so this file runs
even if `detection.py` changes. Extracting one shared core is a planned next
step — **state this openly in the report rather than hiding the duplication**.

```python
WINDOW_SECONDS = 3600   # must be ≥ the LONGEST detector lookback
DEDUP_SECONDS  = 600    # one alert per (attack, subject) per 10 minutes
```

> A 900 s window silently broke Impossible Travel, which looks back 3600 s.
> That is why `WINDOW_SECONDS` is 3600.

**Pydantic models:** `StreamEvent` (all fields optional except `source_ip`) and
`StreamBatch { events: List[StreamEvent] }`.

**`class RollingWindow`**

- `add(event)` appends and calls `_evict()`
- `_evict()` drops events older than `seconds` **measured from the newest event**
- `within(seconds, ref=None)` returns events in the last `seconds` measured back
  from `ref`

> **Why `ref` matters.** During replay, evaluating a whole batch only from the
> batch's newest timestamp means an attack that completed earlier *inside* that
> batch is already outside the lookback and is never detected. Detection
> therefore runs **per event**, not per batch.

**`detect_window(window, new_event)`** — six detectors:

1. **Brute Force** — ≥5 failures per `(ip, username)` in 60 s → 92
2. **Password Spraying** — ≥5 usernames from one IP, `len(sigs) == 1` → 82
3. **Credential Stuffing** — ≥5 usernames, `len(sigs) > 1` → 85
4. **Port Scanning** — ≥10 distinct ports in 120 s → 70
5. **Impossible Travel** — one account, ≥2 countries in 3600 s → 88
6. **Suspicious Failed Logins** — 45. Three guards, all found in rehearsal:
   - suppressed if the IP raised a louder alert (`_recently_loud_ips()` checks
     earlier batches too)
   - skipped if the span ≤ 60 s (a fast burst belongs to brute force)
   - skipped if more than one username (that is spraying or stuffing)
7. **Off-Hours Login** — 20, evaluated only on `new_event`, and only when
   `status ∈ {success, ok, accepted}` **and** `"login" in event_type`

> Without the `event_type` guard, a port scan's successful TCP connects at 3 am
> each produced their own Low alert. Off-Hours dedups on the **account**, not the
> IP, because one person on a mobile network changes IP constantly.

**`_alert(...)`** — builds the alert dict including `mitre`, `action`, `country`,
`ai: None` (reserved for escalation-only fusion), and `_dedup_on`.

**Module state:** `WINDOW`, `_last_fired`, `_hit_counts`, `_clients`, `_alert_seq`.

**`_dedup(alerts)`** — one alert per `(attack_type, subject)` per
`DEDUP_SECONDS`, with a suppressed-hit counter attached as `hits`.

**Endpoints**

| Route | Behaviour |
|---|---|
| `POST /ingest/stream` | **Requires `X-API-Key` = `INGEST_API_KEY`** (401 wrong/missing, 503 if the server has no key). Max 1000 events per batch, field lengths capped. Per-event detection + dedup, broadcasts `alert`, `stats` and an `events` ticker built from the last 4 events. Returns `{accepted, alerts, events_seen}` |
| `WS /ws/live` | Accepts, then waits up to 5 s for `{"type":"auth","token":<login token>}` as the **first message**. Invalid or missing → `{"type":"error"}` and close code **1008**; valid → `{"type":"auth_ok"}`, then registers the client and sends stats. Browsers cannot set headers on a WebSocket, hence the first-message handshake |
| `POST /ingest/reset` | **Requires `X-API-Key`.** Rebuilds `WINDOW` and clears dedup state between demo runs |

> ⚠ **All state is in module-level globals.** A second Uvicorn worker would have
> its own window and its own client list. This is single-process only.

---

### 4.12 `backend/incidents.py` — 207 lines ✅ WIRED IN

**Primary responsibility.** Group database alerts into incidents with timelines.

**The grouping logic is NOT here.** It is in `eval/correlate.py`, a pure
function. `incidents.py` adds that folder to `sys.path` and imports it:

```python
_EVAL_DIR = os.path.join(os.path.dirname(_BACKEND_DIR), "eval")
if _EVAL_DIR not in sys.path:
    sys.path.insert(0, _EVAL_DIR)
try:
    from correlate import correlate as _correlate
    CORRELATE_ERROR = None
except Exception as exc:
    _correlate = None
    CORRELATE_ERROR = "%s: %s" % (type(exc).__name__, exc)
```

> **Why one copy.** The same file serves the evaluation harness and the running
> product, so a change proven on labelled data is the same change that ships.
> The import is guarded so a failure reports the problem instead of preventing
> the whole backend from starting.

| Function | Behaviour |
|---|---|
| `alert_to_dict(alert)` | Database row → the shape `correlate()` expects, stating `ips`/`users` directly rather than as event indices |
| `incident_to_json(inc)` | ISO-formats datetimes, counts alerts, flattens the timeline |
| `build_incidents(db, window_minutes=60)` | Plain function, not an endpoint. Skips alerts with `detected_at is None`, computes `reduction_percent` |

> **Why `build_incidents` is a plain function:** FastAPI fills `Query` defaults
> only when *it* calls the function. Calling one endpoint from another passes the
> `Query` object itself instead of the number.

| Route | Returns |
|---|---|
| `GET /incidents` and `GET /incidents/` | Full incidents with timelines |
| `GET /incidents/summary` | Just the tile numbers |

**Stated limit (from the file's own header):** correlation joins alerts sharing
an actor within one hour. Two different people behind one office address, acting
at the same time, would be joined into one incident. **That false-join rate is
untested.**

---

### 4.13 `backend/ledger.py` — 396 lines ✅ WIRED IN

**Primary responsibility.** An append-only, tamper-evident record where each
entry carries a SHA-256 fingerprint of the entry before it.

**Model `LedgerEntry`** (table `ledger_entries`): `id`, `seq`, `event_type`,
`summary`, `payload`, `prev_hash` (64), `row_hash` (64, indexed), `created_at`.
**Never UPDATEd, never DELETEd.**

Event types: `alert_recorded`, `detection_run`, `alerts_cleared`, `seal`.
`GENESIS_HASH = "0" * 64`.

**Self-creating table (line 69):**

```python
Base.metadata.create_all(bind=engine, tables=[LedgerEntry.__table__], checkfirst=True)
```

> Needed because `main.py` calls `create_all()` at the top but imports this
> module at the bottom. Without this line every endpoint failed with
> `no such table: ledger_entries`.

**`canonical(payload)`** — `json.dumps(sort_keys=True, separators=(",", ":"))`.
Sorting matters: `{"a":1,"b":2}` and `{"b":2,"a":1}` are the same dict but
different text, and the same event would hash two ways.

**`compute_hash(seq, event_type, payload_json, created_at, prev_hash)`** —
SHA-256 over `"|".join([prev_hash, str(seq), event_type, payload_json,
created_at.isoformat()])`.

> 🚫 **DO NOT CHANGE THE ORDER OR CONTENT OF THESE FIELDS.** Every stored hash
> was built from this exact recipe. Reorder them and every historical entry
> reports as tampered.

**`alert_fingerprint(alert)`** — SHA-256 (first 32 chars) over attack type,
source IP, username, risk score, detected_at and the first 200 chars of evidence.

> **Why not `alert.id`?** `run_all()` deletes every alert and re-inserts, and
> SQLite then **reuses** ids 1, 2, 3… so today's alert #1 is a different attack
> from yesterday's. Deduplicating on id would silently skip real alerts.

**`verify(db)`** — walks the chain in `seq` order and checks three things,
reporting the **first** break because everything after it is untrustworthy:

1. **Missing link** — `e.seq != expected_seq` means rows were deleted
2. **Broken pointer** — `e.prev_hash != expected_prev`
3. **Altered contents** — recomputed hash ≠ stored `row_hash`

**`create_seal(db)`** — refuses with **409** if the chain is already broken.
Appends a `seal` entry recording the head hash and entry count.

> **Honest limit, stated in the file header:** a hash chain proves the book is
> internally consistent, not that it is the original book. A seal only matters
> once it leaves the system — printed, emailed, published somewhere an attacker
> cannot reach.

| Route | Behaviour |
|---|---|
| `GET /integrity/status` | `verify()` + `alerts_in_system`, `alerts_recorded`, `unrecorded`, `last_seal` |
| `POST /integrity/verify` | Runs `verify()` |
| `POST /integrity/sync` | Chains any unrecorded alerts; idempotent |
| `POST /integrity/seal` | Publishes a seal |
| `GET /integrity/entries?limit=25` | Newest-first, hashes truncated to 12 chars |
| `POST /integrity/record-detection-run` | Records a detection run |

> **The ledger survives `run_all()`.** `detection.run_all()` deletes alerts but
> never touches `ledger_entries`, so attack history persists across detection runs.

---

### 4.14 `backend/live_detection.py` — 236 lines ❌ **BROKEN — DEAD CODE**

**Primary responsibility (intended).** Per-entry live detection writing straight
to the database.

**Actual status: this file cannot be imported.** Verified:

```
>>> import live_detection
ImportError: cannot import name 'detect_port_scanning' from 'detection'
```

**Three import errors:**

| It imports | `detection.py`/`explain.py` actually define |
|---|---|
| `detect_port_scanning` | `detect_port_scan` |
| `detect_off_hours_login` | `detect_offhours_login` |
| `explain_alert` | `generate_explanation` |

**Two further incompatibilities even if the imports were fixed:**

- It calls detectors as `detect_brute_force(log_entry, buffer)` returning a bool.
  The real signature is `detect_brute_force(db, logs)` returning an **int count**
  and writing alerts as a side effect.
- It constructs `LogEntry(user_id=...)` and `Alert(user_id=...)`. **Neither table
  has a `user_id` column** (§4.3).

**It is imported by nobody.** `main.py` imports `live`, not `live_detection`.

> **Recommendation: delete this file.** It is superseded by `live.py`, which
> works, is wired in, and takes the better architectural approach (in-memory
> window rather than a database round-trip per event).

---

### 4.15 `backend/log_collector.py` — 331 lines 🟡 UNWIRED

**Primary responsibility.** Parse logs from five source types into a standard
dict. **Imported by nobody.**

| Class | Methods |
|---|---|
| `LogCollector` | `parse_csv_log`, `parse_apache_log`, `parse_ssh_log`, `parse_firewall_log`, `parse_json_log` (all `@staticmethod`) |
| `FileLogReader` | `read_new_lines()` — seeks to `last_position`, reads, updates position. The core of a log-tailing agent. |
| `SyslogSimulator` | `generate_ssh_logs(count)`, `generate_apache_logs(count)` |
| `WazuhConnector` | `parse_wazuh_alert(alert)` — reads `rule.description`, `data.srcip`, `data.user`, `data.dstport`, `data.geoip.country_name` |

**`parse_ssh_log` handles three real sshd patterns:** `Invalid user X from IP`,
`Failed password for X from IP`, `Accepted password for X from IP`.

> ⚠ **Schema mismatch.** This file emits `status: "failure"` / `"success"` and
> `username: "unknown"`. The canonical schema used by `detection.py` expects
> `event_type: "login_failed"` / `"login_success"` and `username: None`. **Wiring
> this in without a translation layer would silently produce zero detections.**
>
> `WazuhConnector` is the seed of the strategically valuable "read Wazuh's
> output" integration, but it is untested against real Wazuh alerts.

---

### 4.16 `backend/alert_manager.py` — 337 lines 🟡 UNWIRED, INCOMPATIBLE

**Primary responsibility.** Deduplication, grouping, correlation, filtering and
prioritisation. **Imported by nobody.**

| Class | Key methods |
|---|---|
| `AlertDeduplicator` | `fingerprint_alert` (MD5 of type_ip_user), `is_duplicate(db, user_id, alert, window=60)` |
| `AlertGrouper` | `group_alerts_by_source_ip`, `..._by_type`, `..._by_user`, `summarize_group` |
| `AlertCorrelator` | `detect_attack_chain(db, user_id)` — three hard-coded patterns: Post-Compromise Access, Reconnaissance + Exploitation, Account Compromise |
| `AlertFilter` | `filter_by_risk_level`, `filter_by_attack_type`, `filter_by_time_range`, `filter_by_ip_range`, `get_top_offenders`, `get_trending_attacks` |
| `AlertPrioritizer` | `priority_score` (+15 for >5 repeats, +10 for >2, +20 for Impossible Travel, +15 for off-hours on admin/root), `sort_by_priority` |

> ⚠ **Every database query filters on `Alert.user_id`, which does not exist**
> (§4.3). These methods import fine but raise at runtime.
>
> ⚠ **Superseded.** `AlertCorrelator`'s three hard-coded patterns are weaker
> than `eval/correlate.py`, which is already wired in via `incidents.py`, is a
> pure function, and has measured results. `filter_by_ip_range` also does
> substring matching rather than real CIDR arithmetic.

---

### 4.17 `backend/detection_config.py` — 285 lines 🟡 UNWIRED

**Primary responsibility.** Externalise detector thresholds to JSON so tuning
needs no code edit. **Imported by nobody.**

`class DetectionConfig` with `_default_config()`, `load_from_file`,
`save_to_file`, `get_detector_config`, `is_detector_enabled`, `get_threshold`,
`get_risk_level`, `get_risk_score`, `is_ip_whitelisted`, `is_user_whitelisted`,
`to_dict`. Module-level singleton via `get_config()` / `load_config(path)`.

Includes a `global` section with `deduplication_window_seconds`,
`whitelist_ips`, `whitelist_users`, `log_retention_days`, `alert_retention_days`.

> ⚠ **Its values disagree with the running system.** This matters because
> someone reading this file would quote the wrong numbers:
>
> | Detector | `detection_config.py` | `detection.py` (actual) |
> |---|---|---|
> | brute_force score | 85 | **92** |
> | credential_stuffing score | 75 | **85** |
> | password_spray score | 80 | **82** |
> | impossible_travel | "Critical" / 95 | **High / 88** |
> | port_scanning window | 60 s | **120 s** |
> | suspicious_failed_logins score | 70 | **45** |
> | off_hours | 9–18 "Medium" / 60 | **0–5 Low / 20** |
>
> `detection.py` is the source of truth.

---

### 4.18 `backend/load_test.py` — 415 lines 🟡 STANDALONE

**Primary responsibility.** Generate realistic attack traffic and measure
throughput. Run with `python load_test.py --mode full --duration 60`.

`class AttackScenarioSimulator(seed=42)` with `brute_force_scenario(count=10)`,
`credential_stuffing_scenario(count=15)`, `port_scanning_scenario(count=20)` and
normal-traffic generation. Each scenario is calibrated to trip a specific
detector.

> ⚠ Emits `status: "failure"` and `event_type: "login"` — the same schema
> mismatch as `log_collector.py` (§4.15). It matches `live.py`'s `_failed()`
> check but **not** `detection.py`'s `event_type == "login_failed"`.

---

### 4.19 `backend/nlp_log_analyzer.py` — 405 lines 🟡 STANDALONE

**Primary responsibility.** Classify a raw log line into one of nine attack
intents using regex patterns, optionally falling back to BERT.

`class AttackIntent(Enum)` — `BRUTE_FORCE`, `CREDENTIAL_STUFFING`,
`RECONNAISSANCE`, `PRIVILEGE_ESCALATION`, `DATA_EXFILTRATION`,
`LATERAL_MOVEMENT`, `PERSISTENCE`, `DENIAL_OF_SERVICE`, `MALWARE_DEPLOYMENT`,
`UNKNOWN`.

`class NLPLogAnalyzer(mode="fast", use_bert=False)`:

| Method | Behaviour |
|---|---|
| `_compile_patterns()` | 4–6 pre-compiled case-insensitive regexes per intent |
| `analyze_log_fast(raw_log)` | Counts pattern matches per intent, returns the best |
| `analyze_log_bert(raw_log)` | `facebook/bart-large-mnli` zero-shot, 512-token truncation |
| `analyze_log_hybrid(raw_log, threshold=0.7)` | Regex first, BERT only if uncertain |
| `extract_severity(intent)` | Maps intent → `{severity, risk_score, actions}` |
| `batch_analyze(logs)` | List comprehension |

`class EnhancedLogEntry` wraps a log dict and attaches `attack_intent`,
`intent_confidence` and `severity`.

> ⚠ **The confidence metric is mathematically weak and this explains the
> observed 17–40% values.** Line 156:
>
> ```python
> confidence = min(match_count / len(patterns), 1.0)
> ```
>
> Confidence is *the fraction of that intent's patterns that matched*. A log
> matching 1 of 6 brute-force patterns scores 0.17 even when the match is
> unambiguous. A correct, certain classification can never exceed ~0.17–0.33
> unless several patterns happen to overlap. **Fixing this is a prerequisite to
> quoting any accuracy figure.**
>
> ⚠ The docstring's "85% / 95%" accuracy claims are **estimates, never
> measured**. The team's own report says not to quote them.

---

### 4.20 `backend/nlp_enhanced_detection.py` — 441 lines 🟡 STANDALONE

**Primary responsibility.** Wrap existing alerts with NLP intent, confidence,
recommended actions and an adjusted risk score. Imports `nlp_log_analyzer`; is
itself imported by nobody.

| Class | Behaviour |
|---|---|
| `NLPEnhancedDetector` | `enhance_alert(alert, raw_log_message)` adds `attack_intent`, `intent_confidence`, `recommended_actions`, `urgency`, `nlp_adjusted_risk`, `nlp_evidence` |
| | `_adjust_risk_score(base, confidence, severity)` — `base + confidence*10 + {CRITICAL:15, HIGH:10, MEDIUM:5, LOW:0}`, capped at 100 |
| | `_explain_confidence(result)` — three-band text |
| `NLPCorrelator` | `_define_attack_chains()` — intent-pair → pattern mapping, e.g. `("reconnaissance", "credential_stuffing")` |

> ⚠ **`_adjust_risk_score` can only raise a score, which is consistent with the
> escalation-only policy — but it is a *different* escalation path from
> `ai_engine.py` and the two have never been reconciled.** Wiring this in
> without deciding which one wins would produce inconsistent risk scores.

---

### 4.21 `backend/nlp_training.py` — 409 lines 🟡 STANDALONE

**Primary responsibility.** Tooling to label logs, export datasets, fine-tune
BERT and evaluate the result.

| Class | Methods |
|---|---|
| `TrainingDataGenerator` | `create_labeled_dataset(logs, labels)` (raises if lengths differ), `export_to_csv`, `export_to_jsonl` (HuggingFace format) |
| `FineTuner` | BERT fine-tuning scaffolding |

Truncates text to 512 characters for BERT's token limit. Nothing has been
trained; this is scaffolding only.

---

### 4.22 `backend/evaluate_benchmark.py` — 214 lines

**Primary responsibility.** Score the Isolation Forest against a labelled
benchmark (CIC-IDS2017 / CIC-DDoS2019 / UNSW-NB15).

| Function | Behaviour |
|---|---|
| `load_and_clean(path)` | Strips header whitespace (real CIC files ship with leading spaces), finds the label column, samples to `MAX_ROWS = 200_000` with `random_state=42`, builds `y_true` (anything not BENIGN/NORMAL/0 is an attack), drops `IDENTIFIER_COLUMNS`, keeps numerics, replaces ±inf with NaN → 0, drops zero-variance columns |
| `evaluate(X, y_true)` | `IsolationForest(n_estimators=200, contamination=clip(y.mean(), .001, .5), random_state=42, n_jobs=-1)`. **Labels are never shown to the model** — used only afterwards |
| `report(...)` | Prints and writes `benchmark_results.md` |

`IDENTIFIER_COLUMNS` are dropped so the model cannot "cheat" by memorising
addresses instead of learning behaviour.

---

### 4.23 `backend/diagnose_benchmark.py` — 54 lines

**Primary responsibility.** Explain the contradiction in the benchmark result:
precision 0.0000 and recall 0.0000 alongside ROC-AUC 0.6713.

Four sections: (1) attack vs benign score percentiles, (2) a threshold sweep
from 1% to 50%, (3) the labels of the 2,000 most anomalous flows, (4) a
supervised `RandomForestClassifier` sanity check on identical features.

Findings are in §5.3.

---

### 4.24 `backend/requirements.txt`

15 dependencies in five groups: web framework, database, auth, ML, reporting.

> ⚠ Two entries exist because the container failed to start without them:
> `pydantic[email]` (for `EmailStr` in `schemas.py`) and `pandas` (for the
> benchmark scripts).

### 4.25 `backend/Dockerfile`

`python:3.13-slim`. `PYTHONDONTWRITEBYTECODE=1`, `PYTHONUNBUFFERED=1`.
`requirements.txt` is copied and installed **before** the source, so editing
`main.py` rebuilds in seconds. Creates a non-root `sentinel` user (uid 1000).
`CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]` — the
`0.0.0.0` bind is required inside a container.

### 4.26 `backend/.dockerignore`

Excludes `.venv/`, `__pycache__/`, `*.db`, `*.sqlite`, `.env`, `.DS_Store`.

### 4.27 `backend/package.json` + `package-lock.json` ⚠ STRAY

Contains `chart.js` and `react-chartjs-2` — **frontend dependencies sitting in
the backend folder**, along with a `node_modules/` directory. Not tracked by git
and not used by anything. Safe to delete.

### 4.28 `backend/README.md` / `backend/benchmark_results.md`

Backend run instructions, and the saved benchmark output respectively.

---

### 4.29 `eval/correlate.py` — 383 lines ⭐ SHARED WITH THE BACKEND

**Primary responsibility.** Join separate alerts into one incident with a
timeline. **A pure function** — no database, no network, no printing.

```python
JOIN_SECONDS = 3600
CORROBORATION_BONUS = 6
DEFAULT_SEVERITY = 40
```

**`SEVERITY`** — 13 entries, 0–100, documented so the score can be explained
rather than appearing by magic: `sudo_after_su` 90, `service_account_escalation`
85, `login_success_after_failures` 80, `impossible_travel` 70,
`credential_stuffing` 60, `brute_force` 55, `web_scan` 45, `suspicious_ip` 40,
`port_scan` 35, `new_source_off_hours` 30, `off_hours_access` 25,
`failed_login` 20.

| Function | Behaviour |
|---|---|
| `build_identity_links(events)` | Reads OpenVPN's `pool returned IPv4=` line — the only line carrying both the dial-in address and the certificate name |
| `class Union` | Union-find with path compression |
| `alert_entities(alert, events)` | **Accepts both shapes**: alerts carrying `ips`/`users`/`hosts` directly (live backend) or `evidence` as event indices (evaluation) |
| `severity_of(name)` | Loose matching — lowercases, replaces spaces and hyphens, so `"Brute Force"` finds `brute_force` |
| `correlate(alerts, events=None, join_seconds=3600)` | Sorts by time, resolves identities, joins alerts sharing an actor/ip/user/host within the window, then calls `merge_incidents` |
| `merge_incidents(...)` | Repeats until stable, because merging two incidents can make a third match |
| `finish(inc)` | Risk = worst severity + 6 per additional agreeing detector, capped at 100. Levels: critical ≥80, high ≥60, medium ≥40, else low |

**Two things deliberately NOT linked:**

- the handed-out pool address (10.9.0.x) — the VPN reuses those between people
- any address merely mentioned in a message — `PUSH_REPLY` names the VPN
  server's own gateway, which belongs to everyone

**Titles are chosen by the WORST thing that happened, not the first.** An
attacker who guessed a password and got in is not "being probed" — they are
inside:

| Condition | Title |
|---|---|
| escalat / sudo / root | "Server compromised - attacker gained administrator access" |
| success + fail/after | "Account taken over - attacker guessed a password and got in" |
| webshell / upload | "Malicious file uploaded to the web server" |
| travel | "Same account used from two impossible places" |
| scan / brute / stuff | "System being probed for weaknesses" |
| otherwise | "Unusual access" |

---

### 4.30 `eval/detectors.py` — 340 lines

**Primary responsibility.** The AIT-dataset detection rules, kept apart from the
scoring machinery. Every detector returns
`{ts, detector, subject, reason, evidence: [int], hits}`.

**Two rules every detector follows:** *one alert per episode* (a twenty-minute
attack produces one alert that keeps gathering evidence, not hundreds), and
*evidence is the claim* (whatever is in `evidence` is exactly what gets scored).

| Detector | Logic |
|---|---|
| `detect_web_scan(events, window=60, threshold=20, quiet=600)` | ≥20 4xx responses from one IP in 60 s. **Once an IP is being alerted on, every request from it joins the episode** — which is how a successful webshell upload buried inside a scan gets noticed |
| `detect_service_account_escalation(events)` | `su_success` where `from_user ∈ SERVICE_ACCOUNTS` (`www-data`, `apache`, `nginx`, `nobody`, `daemon`). A web server should never become a person |
| `detect_off_hours_access(...)` | **The naive rule, kept on purpose as a comparison.** Excluded from the shipping system and reported separately so the cost of a naive time rule can be measured rather than argued about |
| `detect_new_source_off_hours(..., warmup_hours=24)` | Learns which addresses belong for 24 h, then flags a first-ever appearance during 00:00–05:00. Staff keep the same addresses; an intruder's is new by definition |
| `detect_sudo_after_su(events, within=1800)` | `sudo_command` within 30 min of `su_success` on the same `(host, user)`. All commands join one session alert |

```python
ALL_DETECTORS = [web_scan, service_account_escalation, new_source_off_hours, sudo_after_su]
COMPARISON_DETECTORS = [("off_hours_access (naive)", detect_off_hours_access)]
```

---

### 4.31 `eval/score.py` — 366 lines

**Primary responsibility.** Run the detectors over loaded events and measure
them against AIT ground truth.

**Two kinds of number, reported deliberately because they disagree:**

- **Event level** — of the log lines flagged, how many were really attack lines.
  Comparable with the literature, but dominated by whichever stage is noisiest.
- **Stage level** — of the attack stages AIT labelled, how many raised an alert
  and how long after the stage began. A quiet stage counts the same as a loud one.

> A detector that groups a 4,000-request scan into ONE alert scores worse on
> event-level recall than one that screams 4,000 times, and better on every
> measure that matters. Reporting both keeps the evaluation honest.

| Function | Behaviour |
|---|---|
| `load_events()` | Reads `events.jsonl`, parses `_ts`, sorts |
| `score(events, alerts)` | TP/FP/FN, precision, recall, F1, `good_alerts`, `noise_alerts`, `noise_per_day` |
| `stage_coverage(events, alerts)` | Per AIT stage: total, caught, detection latency |
| `print_report(...)` | Formatted output; `"already"` latency means we were already alerting when the stage began |
| `print_alerts(...)` | "The analyst's inbox" — always shows real alerts however long the noise list grows |
| `print_incidents(...)` | The headline: alerts → incidents and the reduction percentage |
| `print_identity_links(events)` | Which addresses and names resolved to one actor |
| `sweep(events, thresholds)` | Web-scan threshold vs precision/recall/noise |
| `main()` | Also prints a **baseline section**: the original login-based detectors cannot fire on this dataset because it contains **zero failed-login events** — "recall 0.000 - this is the finding that motivates the work below" |

Writes `eval/results/baseline.json`.

---

### 4.32 `eval/ait_loader.py` — 428 lines

**Primary responsibility.** Turn AIT dataset logs (apache, auth, openvpn) into
one time-ordered `events.jsonl` with ground-truth labels attached.

Config via `AIT_ROOT` (default `~/sentinelai-data`), reading `gather/` and
`labels/`. `YEAR = 2022` because auth.log uses syslog format, which carries no
year, and the `russellmitchell` capture runs 21–25 January 2022.

`load_labels(relative_path)` returns `{line_number: [label, ...]}`; lines not
listed are normal traffic. Unparsed lines are collected in `MISSED` (max 3
samples per file) and printed at the end **so the parser can be fixed rather
than silently losing evidence**.

---

### 4.33 `eval/wazuh_compare.py` — 216 lines

**Primary responsibility.** Compare SentinelAI against Wazuh on the same
break-in, using the AIT researchers' **published** Wazuh alerts — so no one can
say the competition was crippled.

`ATTACK_START = 2022-01-24 03:01 UTC`, `ATTACK_END = 2022-01-24 13:51 UTC`
(10.8 hours), from AIT ground truth.

Prints: total alerts by tool (Wazuh / Suricata / AMiner), what the researchers
labelled them, the ten loudest rules, alerts during the attack window, and a
side-by-side table.

**The script explicitly uses the attack window — not the whole four days — as
the fair headline**, because Wazuh was also watching antivirus and package logs
that SentinelAI never reads.

**It ends with a section titled "WHAT THIS COMPARISON DOES NOT SAY", listing
four limitations:** Wazuh watches more log types; Wazuh was running untuned
defaults; this is one scenario from one dataset; Wazuh is a mature product and
the comparison covers one narrow thing — how many separate items a human must
read for a single break-in.

---

### 4.34 `eval/results/baseline.json` — measured results

| Detector | TP | FP | Precision | Recall | F1 | Alerts | Noise/day |
|---|---|---|---|---|---|---|---|
| `web_scan` | 7,689 | 12 | 0.9984 | 0.9946 | 0.9965 | 1 | 0.0 |
| `service_account_escalation` | 1 | 0 | 1.0000 | — | — | 1 | 0.0 |
| `new_source_off_hours` | 2 | 0 | 1.0000 | — | — | 1 | 0.0 |
| `sudo_after_su` | 3 | 0 | 1.0000 | — | — | 1 | 0.0 |
| **combined** | **7,694** | **12** | **0.9984** | **0.9952** | **0.9968** | **4** | **0.0** |

**Correlation: 4 alerts → 1 incident (75.0% reduction).** Span 4.29 days.

> Single-detector recall is near zero **by design** — each detector targets one
> stage, so it "misses" the other 7,700 attack events. Only the combined row's
> recall is meaningful.

---

### 4.35 `frontend/app/layout.js` — 19 lines

Root layout. Imports `globals.css`, renders `<CircuitBackground />` **once** so
every page inherits it, then `{children}`. Exports `metadata` with the title
"SentinelAI".

### 4.36 `frontend/app/page.js` — 122 lines — Login

`"use client"` on line 1. State: `email`, `password`, `message`, `loading`.
Fields start **empty** (`type="email"`, `required`, autocomplete hints). The
pre-filled demo credentials were removed on 5 December 2026.

`handleLogin(e)` calls `e.preventDefault()`, POSTs to
`http://localhost:8000/auth/login`, stores `data.access_token` in
`localStorage`, then `router.push("/dashboard")` after 800 ms.

**The biometric SVG** is a 220×220 `viewBox` containing: a dashed rotating outer
ring (16 s), two counter-rotating arcs (10 s) in cyan and red, a static purple
ring, the Lucide fingerprint path set scaled via
`transform="translate(54.8,54.8) scale(4.6)"`, and a red scan line animated with
`animateTransform` + `animate` on opacity (3.2 s).

### 4.37 `frontend/app/register/page.js` — 170 lines

State: `fullName`, `email`, `password`, `message`, `loading`. Client-side checks:
all fields non-empty, password ≥ 6 characters. **Two-step flow** — `POST
/auth/register`, then immediately `POST /auth/login` so the new user lands on the
dashboard without typing credentials twice.

### 4.38 `frontend/app/dashboard/page.js` — 331 lines

`const API = "http://localhost:8000"` — **hard-coded**, unlike `/live` and
`/integrity` which read `process.env.NEXT_PUBLIC_API_URL`.

State: `alerts`, `logCount`, `busy`, `error`, `openId`, `query`, `riskFilter`.

| Function | Behaviour |
|---|---|
| `loadData()` | `Promise.all` over `/alerts` and `/logs/count` |
| `runDetection()` | `POST /detect` with the bearer token; 401 → redirect to `/` |
| `downloadReport()` | `GET /reports/pdf` → `res.blob()` → object URL → synthetic `<a>` click → `revokeObjectURL` |
| `openMitre(url)` | `window.open(url, "_blank")` |
| `pill(lvl)` | Maps level to `p-hi` / `p-md` / `p-lo` |

**Filtering** — `visibleAlerts` applies the risk segment and a case-insensitive
substring search across `attack_type`, `source_ip`, `username` and `evidence`.

> **KPI cards and charts always use the FULL `alerts` array, never
> `visibleAlerts`** — so filtering the list never hides the overall context.

The expandable explanation panel renders five rows: headline, What is happening,
Why it is risky, What the AI model thought, MITRE technique, Recommended action
+ urgency.

> ⚠ The MITRE badge is a `<span>` with an `onClick`, not an `<a>`. It is not
> keyboard-focusable — an accessibility gap.

### 4.39 `frontend/app/upload/page.js` — 138 lines

State: `file`, `busy`, `result`, `error`. Hidden `<input type="file">`
(`accept=".csv,.json,.jsonl,.log,.txt"`) triggered by a styled `<label>` drop
zone showing the file name and KB size.

`handleUpload` builds `FormData`, POSTs with only the `Authorization` header —
**`Content-Type` is deliberately not set** so the browser generates the multipart
boundary. On success shows `format_detected`, `rows_saved` and `rows_skipped`.

### 4.40 `frontend/app/live/page.js` — 462 lines

`"use client"` on line 1, with a comment block below it explaining exactly why
it must stay there.

```javascript
const API = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";
const WS_URL = API.replace(/^http/, "ws") + "/ws/live";
const MAX_FEED = 50;  const MAX_TICKS = 6;
```

**Login handshake (December 2026).** `onopen` sends
`{type: "auth", token: localStorage.token}`; the status turns **live** only on
`auth_ok`. An `unauthorized` reply or close code 1008 sends the user to the login
page instead of falling back to demo mode, so demo data is never shown in place
of a failed login.

| Helper | Behaviour |
|---|---|
| `band(s)` | ≥71 high, ≥31 medium, else low |
| `ago(iso)` | "12s ago" / "4m ago" / "2h ago" |
| `parseDrivers(ai)` | Splits on `drivers:`, takes 4, assigns bar weights `92 - i*22` |
| `threatOf(counts)` | ≥3 high → Critical 96%; ≥1 high → Elevated 68%; ≥1 medium → Guarded 38%; else Nominal 12% |

`push(raw, isDemo)` prepends, caps at `MAX_FEED`, sets `fresh: true` and clears
it after 1,200 ms to drive the entry animation. A 1-second interval forces a
re-render so the "ago" labels stay honest.

**`REPLAY`** — seven hand-written alerts covering all seven attack types, used as
a **clearly-labelled fallback** when the backend is unreachable "so a
presentation never dies on stage". Alerts carry `demo: true`.

> ⚠ **This fallback must be disabled or clearly visible during any evaluated
> demonstration.** Showing replay data as live detection would misrepresent the
> system. The code does mark them, but the marking must be visible on screen.

### 4.41 `frontend/app/integrity/page.js` — 415 lines

`const STEP_MS = 55` — **must stay in step with the 55 ms in `integrity.css`**,
or the animation and the counter drift apart.

State: `status`, `entries`, `phase` (`idle | checking | ok | bad`), `busy`,
`counter`, `note`, `offline`.

`load()` fetches `/integrity/status` and `/integrity/entries?limit=25` in
parallel.

**`verify()`** calls `POST /integrity/verify`, but **deliberately holds the
result back** until the visual sweep finishes, so the user watches the check
travel down the records. Sweep length is
`min(entries * 55 + 550, 2200)` ms. A ticker counts up at
`max(16, sweep / total)` ms per entry.

`syncAlerts()` calls `POST /integrity/sync`; a seal action calls
`POST /integrity/seal`.

### 4.42 `frontend/app/NavBar.js` — 93 lines

`"use client"` on line 1. Uses `usePathname()` to apply the `on` class to the
active link. Five links — Dashboard, Upload logs, Live, Incidents, Integrity —
each with an inline SVG icon. `logout()` removes the token from `localStorage` and pushes `/`.
A "System online" status dot sits on the right.

### 4.42a `frontend/app/incidents/page.js` + `incidents.css` — added December 2026

`"use client"` on line 1. Calls `GET /incidents?window_minutes=N` with the login
token (local `authFetch` helper; 401/403 → token removed, back to login). Shows
**alerts → incidents → % reduction**, a window selector (15 min / 1 h / 6 h),
and the incident list sorted critical → low, then risk, then newest. Each card
expands to the risk explanation and a step-by-step timeline. Times are printed
exactly as in the logs (no time-zone conversion). All log-derived text is
rendered through React's default escaping — **never** use
`dangerouslySetInnerHTML` here (log fields are attacker-controlled). The CSS
uses an `.inc-` prefix and makes no third-party font request.

### 4.43 `frontend/app/AlertCharts.js` — 112 lines

`"use client"` on line 1.

```javascript
ChartJS.register(ArcElement, BarElement, CategoryScale, LinearScale, Tooltip, Legend);
```

Chart.js is modular — omitting this leaves the charts blank.

Colours are **plain hex, not CSS variables**, because a `<canvas>` cannot read
them: `#ff3b6b` high, `#ffb020` medium, `#31d67f` low.

Returns `null` when there are no alerts. Renders a **doughnut** (risk
distribution, `cutout: "62%"`) and a **horizontal bar** (`indexAxis: "y"`,
alerts per attack type, tallied with a plain object).

> ⚠ Both this file and `NavBar.js` once had `"use client"` *below* a comment
> block, which made Next.js treat them as server components and silently
> prevented the charts from rendering.

### 4.44 `frontend/app/CircuitBackground.js` — 158 lines

Decorative full-screen SVG, `viewBox="0 0 1440 900"`,
`preserveAspectRatio="xMidYMid slice"`, `position: fixed`, `inset: 0`,
`zIndex: 0`, `pointerEvents: "none"`, `aria-hidden="true"`.

Four documented design principles: **radial composition** (one quadrant drawn,
mirrored four ways), **fade mask** (a radial mask hides traces in the centre so
content stays readable), **depth** (three layers at different opacities), and
**restraint**. Defines a `nodeGlow` Gaussian-blur filter.

### 4.45 Frontend CSS

| File | Lines | Contents |
|---|---|---|
| `globals.css` | 170 | Theme CSS variables (`--blue`, `--cyan`, `--red`), nav, cards, pills, filter bar, explanation panel |
| `page.module.css` | 142 | Login page module styles |
| `live/live.css` | 615 | Feed animations, threat meter, driver bars |
| `integrity/integrity.css` | 471 | Chain node sweep (**55 ms step — keep in sync with `page.js`**), seal styling |

### 4.46 Frontend configuration

| File | Contents |
|---|---|
| `package.json` | Scripts `dev`/`build`/`start`/`lint`; deps chart.js, next 16.2.11, react 19.2.4, react-chartjs-2, react-dom |
| `next.config.mjs` | Empty config object |
| `jsconfig.json` | `"@/*": ["./*"]` path alias |
| `eslint.config.mjs` | Extends `eslint-config-next` |
| `Dockerfile` | **Two-stage**: `node:22-slim` builder runs `npm ci \|\| npm install` then `npm run build`; runner copies only `package.json`, `node_modules`, `.next`, `public`; runs as the built-in `node` user |
| `.dockerignore` | Excludes `node_modules/` — **critical**, since macOS-built modules would break a Linux container |
| `public/` | 5 default Next.js SVGs (file, globe, next, vercel, window) |
| `AGENTS.md` / `CLAUDE.md` | AI assistant notes |

### 4.47 Root files

**`docker-compose.yml`** — three services:

| Service | Detail |
|---|---|
| `db` | `postgres:16-alpine`, named volume `sentinel_db_data`, `healthcheck` using `pg_isready` (5 s interval, 10 retries). **No `ports:` entry** — reachable only by the other containers |
| `backend` | Builds `./backend`, `DATABASE_URL=postgresql+psycopg2://sentinel:${POSTGRES_PASSWORD}@db:5432/sentinelai`, `depends_on: db: condition: service_healthy`, publishes 8000 |
| `frontend` | Builds `./frontend`, publishes 3000, `depends_on: backend` |

> The healthcheck matters: a container being "running" is not the same as
> PostgreSQL being ready to accept queries.

**`.env`** — `SECRET_KEY`, `POSTGRES_PASSWORD`, `INGEST_API_KEY`. **Correctly git-ignored**
(`.gitignore` line 17), verified with `git ls-files`.

**`.gitignore`** — ⚠ contains a real bug, see §8.4.

**`README.md`** — the Week-1 skeleton README. Now **out of date**: it describes
a "hello world" API, lists Tailwind/Redis/XGBoost as the stack, and shows a
folder structure with only `main.py` in the backend.

---

## 5. Core Features & Technical Deep-Dive

### 5.1 Hybrid detection: rules + unsupervised ML

Two independent layers:

| Layer | Catches | Cannot catch |
|---|---|---|
| **Rules** (`detection.py`) | Known attack shapes, with exact evidence | Anything nobody wrote a rule for |
| **Isolation Forest** (`ai_engine.py`) | Statistical outliers with no matching rule | Attacks that look statistically ordinary |

The AI operates on **per-source-IP aggregates**, not per event. Six features per
IP form a "behaviour fingerprint".

### 5.2 Escalation-only risk fusion — the central design decision

```python
fused = max(alert.risk_score, round(100 * (0.6*anomaly + 0.4*(rule/100))))
```

**The AI may raise a risk score. It can never lower one, and never overrules a
rule detection.**

Origin: an Impossible Travel alert scored 88 by rule was fused down to 35,
because the per-IP model cannot see that one *user account* appeared in two
countries. The `max()` makes that mathematically impossible.

### 5.3 Benchmark evidence for the fusion policy

Run on the genuine **CIC-IDS2017 Tuesday** file (445,909 flows → 200,000
sampled, 68 features, 6,247 attacks = 3.1%), whose attacks are FTP-Patator and
SSH-Patator brute force.

| Metric | Value |
|---|---|
| Accuracy | 0.9375 |
| Precision | **0.0000** |
| Recall | **0.0000** |
| F1 | **0.0000** |
| ROC-AUC | 0.6713 |

```
TN = 187,506    FP = 6,247
FN =   6,247    TP =     0
```

**Diagnostic findings:**

| Class | n | median %ile | mean | max |
|---|---|---|---|---|
| BENIGN | 193,753 | 49.09 | 49.46 | **100.00** |
| ATTACK | 6,247 | 70.58 | 66.60 | **87.58** |

No attack ever exceeds the **87.58th percentile**. All 2,000 of the most
anomalous flows were labelled BENIGN.

| Flag top | Caught | Recall | Precision |
|---|---|---|---|
| 1% / 3.1% / 5% / 10% | 0 | 0.000 | 0.000 |
| 20% | 1,435 | 0.230 | 0.036 |
| 30% | 3,517 | 0.563 | 0.059 |
| 50% | 4,934 | 0.790 | 0.049 |

**Supervised control on identical features:**
`RandomForest precision = 1.0000, recall = 0.9984`.

**Interpretation.** Isolation Forest scores how easily a point can be separated
from all others. Brute force generates thousands of *near-identical* flows
forming a dense, self-similar cluster — and a dense cluster is, by Isolation
Forest's own definition, normal-looking. Rare benign events (large transfers,
unusual protocols) sit alone in feature space and dominate the top.

> **The attack hides in its own crowd. The benign oddity stands out alone.**

The supervised result proves data, features and preprocessing are sound — **the
limitation is specific to unsupervised isolation.**

**Why this validates the architecture:** if the AI could overrule rules, it would
have suppressed **every** brute-force detection on this dataset.

> ⚠ **Caveat that must appear in the report.** This benchmark evaluates
> **per-flow** detection. The deployed pipeline aggregates **per source IP**
> first. The honest claim is *"Isolation Forest applied to raw CIC-IDS2017 flow
> features cannot detect high-volume brute force"* — **not** that the deployed
> pipeline fails. Testing the per-IP representation is an open experiment.

### 5.4 Explainability — two independent mechanisms

1. **SHAP attribution** (`ai_engine._compute_drivers`) — names which of the six
   features made an IP look anomalous, appended to evidence as `AI drivers: …`
2. **Template explanations** (`explain.generate_explanation`) — seven fields
   including a MITRE technique, deterministic and reproducible

> This directly addresses the gap identified in the 2026 literature: SOC
> practitioners distrust AI output because of opaque reasoning, and the research
> agenda calls for **auditability and transparent explanation mechanisms**.

### 5.5 Tamper-evident evidence sealing

`ledger.py` implements a SHA-256 hash chain in its own table. Each entry's hash
covers the previous hash plus its own contents, so changing one entry breaks
every entry after it. `verify()` reports the **first** break. `create_seal()`
refuses (409) to seal an already-broken chain.

**Honest limit:** a hash chain proves internal consistency, not originality. A
seal only matters once published outside the system.

### 5.6 Incident correlation

`eval/correlate.py` joins alerts sharing an actor within one hour, resolves VPN
identities via union-find, and merges repeatedly until stable. **Measured
result: 4 alerts → 1 incident, 75% reduction.**

Risk = worst detector severity + 6 per additional agreeing detector.

### 5.7 Real-time streaming

`live.py` keeps a 3,600-second in-memory `RollingWindow`, runs detection **per
arriving event**, deduplicates to one alert per `(attack, subject)` per 600 s,
and broadcasts over `/ws/live`.

### 5.8 Authentication

bcrypt (per-password salt) + JWT HS256 with 60-minute expiry. Tokens live in
`localStorage`; every protected call sends `Authorization: Bearer <token>`; a
401 redirects to `/`.

> ⚠ `localStorage` is readable by any JavaScript on the page, so it is
> vulnerable to XSS. An httpOnly cookie would be stronger.

### 5.9 PDF reporting

`report.py` builds an A4 report in memory: executive summary, colour-coded alert
table with ATT&CK IDs, per-alert findings, and an ATT&CK coverage table.

---

## 6. Database Schema, Data Models & API Contracts

### 6.1 Tables

**`users`** — `id` PK · `full_name` · `email` (unique, indexed) · `password_hash`
· `created_at`

**`log_entries`** — `id` PK · `event_time` (idx) · `source_ip` (idx) · `username`
(idx) · `event_type` (idx) · `status` · `port` · `country` · `password_sig` ·
`uploaded_at`

**`alerts`** — `id` PK · `attack_type` (idx) · `source_ip` (idx) · `username` ·
`risk_level` · `risk_score` · `evidence` · `recommendation` · `detected_at`

**`ledger_entries`** — `id` PK · `seq` (idx) · `event_type` · `summary` ·
`payload` · `prev_hash(64)` · `row_hash(64, idx)` · `created_at`

### 6.2 Relationships

**There are no foreign keys.** Tables are joined logically, not by constraint:

```
users  ─── (no link) ───  log_entries  ─── (logical, via source_ip/username) ───  alerts
                                                      │
                                      (logical, via alert_fingerprint in payload)
                                                      ▼
                                              ledger_entries
```

> **Consequences:** no multi-tenancy, no cascade deletes, and `alerts` is
> ephemeral (cleared by every `run_all()`), which is precisely why
> `ledger_entries` exists.

### 6.3 Canonical event schema

| Field | Type | Required | Used by |
|---|---|---|---|
| `event_time` | datetime | ✅ | all |
| `source_ip` | string | ✅ | all |
| `username` | string | 5 of 8 detectors | brute force, stuffing, spraying, travel, suspicious, off-hours |
| `event_type` | `login_success` / `login_failed` / `connection` | ✅ | all |
| `status` | string | no | context |
| `port` | integer | port scan only | port scan, AI |
| `country` | string | travel only | impossible travel, AI |
| `password_sig` | string | stuffing vs spraying | stuffing, spraying |

**CSV header:**
```
event_time,source_ip,username,event_type,status,port,country,password_sig
```

> ⚠ **The username problem.** Web access logs contain no username. Dropping
> SentinelAI onto Apache logs yields roughly **2 of 8 detectors**. Full value
> needs OS auth logs (`/var/log/auth.log`) or an application integration.
>
> ⚠ **`password_sig` must never be a plaintext password** — a salted hash or
> random per-password token only.

### 6.4 Alert object (as returned by `GET /alerts`)

```json
{
  "id": 1,
  "attack_type": "Brute Force Attack",
  "source_ip": "185.220.101.44",
  "username": "admin",
  "risk_level": "High",
  "risk_score": 92,
  "evidence": "12 failed logins on account 'admin' from 185.220.101.44 (5 within 48s) | AI anomaly score: 0.91 | AI drivers: failed logins (12), event rate per second (0.25)",
  "recommendation": "Block IP 185.220.101.44 and temporarily lock account 'admin'. Enable rate-limiting.",
  "explanation": {
    "headline": "This is a HIGH risk Brute Force Attack detected from 185.220.101.44 against the account 'admin'.",
    "what": "The attacker appears to be trying to guess the password of a single account by trying many passwords very quickly.",
    "why_risky": "This matters because if even one guess succeeds... The final risk score is 92/100, which falls in the HIGH band (71-100)...",
    "ai_view": "The Isolation Forest model rated this source 0.91 out of 1.00 - extremely unusual... The features that contributed most were: failed logins (12), event rate per second (0.25).",
    "action": "Block IP 185.220.101.44 and temporarily lock account 'admin'...",
    "urgency": "Immediate",
    "mitre": {
      "id": "T1110",
      "name": "Brute Force",
      "tactic": "Credential Access",
      "url": "https://attack.mitre.org/techniques/T1110/"
    }
  }
}
```

### 6.5 Complete API reference

#### Core (`main.py`)

| Method | Path | Auth | Request | Response |
|---|---|---|---|---|
| GET | `/` | — | — | `{status, project, message}` |
| GET | `/health` | — | — | `{status: "healthy"}` |
| POST | `/auth/register` | — | `{full_name, email, password}` | **201** `{id, full_name, email, created_at}` · 400 duplicate |
| POST | `/auth/login` | — | `{email, password}` | `{access_token, token_type}` · 401 |
| GET | `/auth/me` | ✅ | — | `UserOut` |
| POST | `/logs/upload` | ✅ | multipart `file` | `{message, format_detected, rows_saved, rows_skipped}` · 400 |
| GET | `/logs/count` | ✅ | — | `{total_log_entries}` |
| POST | `/detect` | ✅ | — | `{rules: {...}, ai: {...}}` |
| GET | `/alerts` | ✅ | — | `[Alert + detected_at + explanation]` |
| GET | `/alerts/{id}/explain` | ✅ | — | `{alert_id, attack_type, risk_level, risk_score, explanation}` · 404 |
| GET | `/reports/pdf` | ✅ | — | `application/pdf` attachment · 404 if no alerts |

#### Streaming (`live.py`)

| Method | Path | Auth | Request | Response |
|---|---|---|---|---|
| POST | `/ingest/stream` | `X-API-Key` | `{events: [StreamEvent]}` (≤ 1000) | `{accepted, alerts, events_seen}` · 401 · 503 · 422 |
| WS | `/ws/live` | login token as first message | `{type:"auth", token}` | `auth_ok`, then `alert` / `stats` / `events` · close 1008 |
| POST | `/ingest/reset` | `X-API-Key` | — | `{status: "reset"}` · 401 · 503 |

#### Integrity (`ledger.py`) — every route requires login (router-level dependency)

| Method | Path | Response |
|---|---|---|
| GET | `/integrity/status` | `{ok, total_entries, head_hash, broken_at, reason, checked_at, alerts_in_system, alerts_recorded, unrecorded, last_seal}` |
| POST | `/integrity/verify` | verification result |
| POST | `/integrity/sync` | `{added, alerts_seen, ...verify}` |
| POST | `/integrity/seal` | `{seal_id, seq, seal, full_hash, entries_covered, created_at}` · **409** if broken |
| GET | `/integrity/entries?limit=25` | `{entries: [{seq, event_type, summary, hash, prev_hash, created_at}]}` |
| POST | `/integrity/record-detection-run?alerts_found=N` | `{seq, hash}` |

#### Incidents (`incidents.py`) — every route requires login (router-level dependency)

| Method | Path | Response |
|---|---|---|
| GET | `/incidents?window_minutes=60` | `{incidents: [...], summary: {...}}` · 422 outside 1–1440 |
| GET | `/incidents/summary` | `{alerts, incidents, reduction_percent, skipped_alerts_without_time, window_minutes, critical, high}` |

**`StreamEvent`:** `event_time?`, `source_ip` (required), `username?`,
`event_type?`, `status?`, `port?`, `country?`, `password_sig?`.

---

## 7. Setup, Configuration & Execution Guide

### 7.1 Option A — Docker (recommended)

**One-time setup**

```bash
# 1. Install Docker Desktop
#    macOS:  brew install --cask docker-desktop
#    then:   open -a Docker      (the app is Docker.app, not "Docker Desktop")

# 2. Get the code
git clone <repository-url>
cd sentinelai

# 3. Create .env
cp .env.example .env            # if absent, create it by hand
python3 -c "import secrets; print(secrets.token_urlsafe(48))"
# paste the output after SECRET_KEY= in .env
```

`.env` must contain (generate each key with the `secrets` command above):

```
SECRET_KEY=<long random key, at least 32 characters>
POSTGRES_PASSWORD=<long random password>
INGEST_API_KEY=<long random key, at least 32 characters>
```

Without `SECRET_KEY` the backend still starts but prints a warning and logs
everyone out on each restart. Without `INGEST_API_KEY`, `/ingest/*` answers 503
(live ingest switched off). Postgres only reads `POSTGRES_PASSWORD` the first
time its volume is created.

**Run**

```bash
docker compose up
```

| Address | What |
|---|---|
| http://localhost:3000 | Application |
| http://localhost:8000/docs | Interactive API docs |

| Command | Effect |
|---|---|
| `docker compose up` | Start |
| `docker compose up --build` | Rebuild — required after changing `requirements.txt` or `package.json` |
| `docker compose down` | Stop and remove containers |
| `docker compose down -v` | **Also erase the database** |
| `docker compose logs backend` | Backend logs only |

### 7.2 Option B — Local (for development, with hot reload)

**Terminal 1 — backend**

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python -m uvicorn main:app --reload   # "python -m" guarantees the venv's Python
```

> If a plain `uvicorn` command fails with `No module named 'sklearn'` although
> the install succeeded, the shell found a *global* uvicorn. Use
> `python -m uvicorn` (and `hash -r` once). The backend reads `sentinelai/.env`
> itself, so `SECRET_KEY` and `INGEST_API_KEY` apply to local runs too.

**Terminal 2 — frontend**

```bash
cd frontend
npm install
npm run dev
```

### 7.3 Which database am I using?

| Started with | Database | Data lives in |
|---|---|---|
| `docker compose up` | PostgreSQL | Docker volume `sentinel_db_data` |
| `uvicorn main:app --reload` | SQLite | `backend/sentinelai.db` |

**Completely separate.** An account registered in Docker will not log in
locally. The switch is the `DATABASE_URL` environment variable (§4.2).

> ⚠ **Never run both at once** — both bind ports 3000 and 8000.

### 7.4 Demonstrating the system

1. Register an account
2. Upload a CSV with the §6.3 header
3. Click **Run detection**
4. Expand an alert → **Why is this High risk?**
5. **Download report** — includes log times, MITRE IDs and recommended actions
6. Visit **Incidents** — switch the window (15 min / 1 h / 6 h) and open a timeline
7. Visit `/integrity` → **Sync** → **Verify** → **Seal**
8. Visit **Live**, then send events with `curl` and the `X-API-Key` (§7.5)

> Log in again shortly before a demo: tokens expire after 60 minutes and every
> protected page then returns to the login screen.

> **CIC-IDS2017 cannot be uploaded to the web app.** The `MachineLearningCSV`
> files contain flow statistics with no source IP, no timestamp and no username.
> Use `evaluate_benchmark.py` for that dataset instead.

### 7.5 Simulating live attacks

Both `/ingest/stream` and `/ingest/reset` need the `INGEST_API_KEY` from
`sentinelai/.env` in an `X-API-Key` header. Without it they answer `401`;
if the server has no key configured at all they answer `503` (fail closed).

```bash
# load the key from .env into this terminal first
export $(grep ^INGEST_API_KEY= .env)

curl -X POST http://localhost:8000/ingest/stream \
  -H "Content-Type: application/json" \
  -H "X-API-Key: $INGEST_API_KEY" \
  -d '{"events":[
    {"source_ip":"45.148.10.92","username":"admin","event_type":"login","status":"failure"},
    {"source_ip":"45.148.10.92","username":"admin","event_type":"login","status":"failure"},
    {"source_ip":"45.148.10.92","username":"admin","event_type":"login","status":"failure"},
    {"source_ip":"45.148.10.92","username":"admin","event_type":"login","status":"failure"},
    {"source_ip":"45.148.10.92","username":"admin","event_type":"login","status":"failure"}
  ]}'
```

Five failures from one IP against one account within 60 s should produce one
Brute Force alert on `/live`. Reset with:

```bash
curl -X POST http://localhost:8000/ingest/reset -H "X-API-Key: $INGEST_API_KEY"
```

### 7.6 Running the evaluation harness

```bash
# Dataset lives OUTSIDE the repo
export AIT_ROOT=~/sentinelai-data
python3 eval/ait_loader.py       # builds eval/events.jsonl
python3 eval/score.py            # writes eval/results/baseline.json
python3 eval/wazuh_compare.py    # needs AIT_ADS set to the alert data set
```

### 7.7 Running the ML benchmark

```bash
cd backend && source .venv/bin/activate
python3 evaluate_benchmark.py Tuesday-WorkingHours.pcap_ISCX.csv
python3 diagnose_benchmark.py Tuesday-WorkingHours.pcap_ISCX.csv
```

### 7.8 Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `port is already allocated` | Another server running. `docker compose down`, or stop the stray `npm run dev`/`uvicorn` |
| `Cannot connect to the Docker daemon` | Docker Desktop not running |
| `ModuleNotFoundError` on backend start | Missing from `requirements.txt`; add it then `docker compose up --build` |
| `email-validator is not installed` | `requirements.txt` must say `pydantic[email]` |
| `no such table: ledger_entries` | `ledger.py` line 69 creates it — do not delete that line |
| Code changed but nothing happened | Docker images snapshot code at build time; use `--build` |
| `Element type is invalid... but got: object` | A component is missing `"use client";` on **line 1** |
| Charts blank | `ChartJS.register(...)` missing, or `"use client"` not on line 1 |
| `git push` → `askpass.sh: No such file` | VS Code launched from a quarantined location; push via GitHub Desktop |

---

## 8. System Status, Design Decisions & AI Handover Notes

### 8.1 Key architectural trade-offs

| Decision | Chosen | Rejected | Reason |
|---|---|---|---|
| **AI/rule conflict** | Escalation-only `max()` | Weighted average | Per-IP model cannot see per-user anomalies; benchmark later confirmed (§5.3) |
| **Explanations** | Deterministic templates | LLM | CO1 flagged LLM cost/availability risk; templates are free, instant, offline, reproducible for audit |
| **ML model** | Isolation Forest | XGBoost | Unsupervised — needs no labelled data, which real deployments lack |
| **Streaming** | Separate `live.py` with duplicated thresholds | Refactor `detection.py` | A bug in new code cannot break the working 499A system. Duplication is acknowledged, not hidden |
| **Correlation logic** | One pure function in `eval/` | Copy in backend | What was measured is what ships |
| **Alert persistence** | `run_all()` deletes all alerts | Incremental | Idempotent and simple; `ledger.py` provides the permanent record |
| **Ledger dedup key** | Content fingerprint | `alert.id` | SQLite reuses ids after delete |
| **Styling** | Plain CSS | Tailwind | Custom biometric/circuit theme |
| **Multi-tenancy** | None (single tenant) | `organisation_id` column | A missed filter is a data leak; per-customer Docker stacks are safer |

### 8.2 Implementation status

| Capability | Status |
|---|---|
| Normalised schema + 3 parsers | ✅ Working |
| 7 rule detectors + AI layer | ✅ Working |
| Escalation-only fusion + SHAP | ✅ Working |
| Explanations + MITRE mapping | ✅ Working |
| PDF reporting | ✅ Working |
| JWT authentication | ✅ Working |
| Docker + PostgreSQL | ✅ Working |
| Live streaming + WebSocket | ✅ Working; API key on ingest, login on WebSocket; end-to-end tested 7 Dec 2026 |
| Authentication on every data route | ✅ Done 5–7 Dec 2026 (§8.8) |
| Incidents page | ✅ Added 7 Dec 2026 |
| Tamper-evident ledger | ✅ Working |
| Incident correlation | ✅ Working, measured (75% reduction) |
| AIT evaluation harness | ✅ Working, measured |
| Wazuh comparison | ✅ Working (needs the AIT alert data set) |
| `live_detection.py` | ❌ **Broken — cannot import** |
| `log_collector.py` | 🟡 Unwired, schema mismatch |
| `alert_manager.py` | 🟡 Unwired, references a non-existent column |
| `detection_config.py` | 🟡 Unwired, values disagree with reality |
| NLP modules (3) | 🟡 Standalone, confidence metric flawed |
| Log shipper agent | ❌ Not built |
| Per-customer API keys | 🟡 One shared `INGEST_API_KEY`; per-customer keys not built |
| Multi-tenancy | ❌ Not built |
| HTTPS / TLS | ❌ Not configured |

### 8.3 Known limitations — state these honestly

| Limitation | Detail |
|---|---|
| **Not inline** | Analyses logs; cannot block an attack in progress |
| **Unsupervised ceiling** | Cannot detect dense-cluster attacks per-flow (§5.3) |
| **No concept drift handling** | Model retrains each run; no memory between uploads |
| **Thresholds duplicated** | `detection.py` and `live.py` must be kept in sync by hand |
| **Single process only** | `live.py` state is in module globals |
| **No multi-tenancy** | All users share one pool of logs and alerts |
| **Correlation false-join rate untested** | Two people behind one office IP would merge |
| **Adversarial evasion** | An attacker pacing below thresholds evades the rules |
| **Apache logs lose port/country** | Port Scanning and Impossible Travel cannot fire on them |
| **CORS hard-coded** | `http://localhost:3000` only |
| **Open WebSocket outlives its token** | A `/live` socket is not closed when the 60-minute token expires; the next reconnect needs a fresh login |
| **One shared ingest key** | Every sender uses the same `INGEST_API_KEY`; there is no per-sender key or rotation yet |
| **Web-log usernames** | Apache/Nginx parsing stores the attacked page (e.g. `/wp-login.php`) in `username`; reports label it as a page, but the schema is unchanged |
| **Incident reduction depends on the data** | Demo database: 25 alerts → 23 incidents (8%, 19 unrelated attackers). AIT: 4 → 1 (75%, one multi-step attack). Do not quote the demo figure as the result |
| **Live page demo fallback** | Must be visibly marked during evaluation |

> **Legal note:** only analyse logs from systems you own or have written
> permission to test.

### 8.4 Repository hygiene problems — ✅ fixed 5 December 2026 (commit `e81acc4`)

> Kept for the record. `.gitignore` now has separate `*.db` and `*.backup`
> rules and the three files below are untracked. They remain in two old commits
> (`b1f96c0`, `d0ea9ef`); `.env` was never committed.

**1. The `.gitignore` is corrupted.** Line 31 reads:

```
*.db*.backup
```

This should be **two** lines (`*.db` and `*.backup`). They merged because
`echo "*.backup" >> .gitignore` appended to a file whose last line had no
trailing newline. **Neither pattern now works.**

**Verified consequences:**

| File | Status |
|---|---|
| `.env` | ✅ ignored (line 17) — **the secret key is safe** |
| `backend/Tuesday-WorkingHours.pcap_ISCX.csv` | ✅ ignored |
| `backend/sentinelai.db` | ✅ untracked (`e81acc4`) |
| `backend/auth.py.backup` | ✅ untracked (`e81acc4`) |
| `backend/database.py.backup` | ✅ untracked (`e81acc4`) |

The committed SQLite database contains user accounts and bcrypt password hashes.
Hashes are not plaintext, but this still does not belong in a public repository.

**Fix:**

```bash
cd ~/Documents/sentinelai
# repair the gitignore
printf '\n*.db\n*.sqlite3\n*.backup\n' >> .gitignore
# untrack (keeps the files on disk)
git rm --cached backend/sentinelai.db backend/auth.py.backup backend/database.py.backup
git add .gitignore
git commit -m "Fix corrupted gitignore; untrack database and backup files"
```

> Note: this removes them from future commits but **not from history**. For a
> student project that is acceptable; for anything public, rotate any credential
> that was ever in that database.

**2. Stray frontend files in `backend/`** — `package.json`,
`package-lock.json`, `node_modules/`. Untracked; safe to delete.

### 8.5 Documentation that is out of date

| File | Problem |
|---|---|
| `README.md` | Still the Week-1 skeleton. Claims Tailwind, Redis, XGBoost; shows a folder tree with only `main.py` |
| `detection_config.py` | Thresholds disagree with `detection.py` (§4.17) |
| NLP docstrings | "85%/95% accuracy" are unmeasured estimates — **do not quote** |

### 8.6 🤖 AI handover notes — read before editing

**Ground truth, in priority order:**

1. `detection.py` is the source of truth for thresholds — **not**
   `detection_config.py`
2. `live.py` is the live streaming engine — **not** `live_detection.py`
3. `eval/correlate.py` is the correlation logic — **not**
   `alert_manager.AlertCorrelator`
4. `explain.MITRE_MAP` is the single MITRE source; `report.py` imports it

**🚫 Do not change without reading the evidence first:**

| Line | Why |
|---|---|
| `ai_engine.py` lines 141–144 — the `max()` | §5.2 and §5.3. Removing it would have suppressed every brute-force detection on CIC-IDS2017 |
| `ledger.py` `compute_hash()` field order | Every stored hash used this recipe; reordering reports all history as tampered |
| `ledger.py` line 69 `create_all(...)` | Without it: `no such table: ledger_entries` |
| `live.py` `WINDOW_SECONDS = 3600` | A shorter window silently breaks Impossible Travel |
| `"use client";` on line 1 of any component | Below a comment → `Element type is invalid... but got: object` |
| `integrity.css` 55 ms ↔ `integrity/page.js` `STEP_MS` | Animation and counter drift apart |
| `report.py` `"ATT&amp;CK"` | reportlab treats `&` as an entity start |
| `report.py` `_safe()` around every data value | Log text is attacker-controlled. Unescaped, one `<` crashed the PDF, `<link>` planted a phishing link, `<img>` made the server open its own files |
| `auth.py` — no hard-coded `SECRET_KEY` fallback | The old fallback was public on GitHub; anyone could forge tokens |
| `dependencies=[Depends(get_current_user)]` on the `ledger` and `incidents` routers | Router-level, so new routes there are protected by default |
| `live.py` `require_ingest_key` (`secrets.compare_digest`) and the WebSocket first-message auth | Removing either reopens fake-event injection, data wipe or alert snooping |
| `detection.py` `event_time=` passed to `_add_alert` | Without it every alert gets the detection-run time and incident timelines collapse |

**Do not claim:**

- that the benchmark proves the deployed pipeline fails — read the §5.3 caveat
- any NLP accuracy figure — none has been measured
- that `log_collector.py` works — it is untested and its schema does not match

**Working with this user:** they are a beginner. Explain each change in simple
Bangla (10th-grade level), one step at a time, with exact commands. Re-check every
change before handing it over (tests, then the running app). Prefer small,
targeted edits to existing files; if the user must paste code, give whole files,
never fragments. Commits and pushes are done with GitHub Desktop.

### 8.7 Logical next steps

**Immediate hygiene (hours)**

1. ~~Fix `.gitignore` and untrack the database (§8.4)~~ ✅ 5 Dec 2026
2. Delete `live_detection.py` — it cannot run
3. ~~Add `Depends(get_current_user)` to the three unprotected endpoints~~ ✅ 5 Dec 2026 (plus `/incidents`, `/integrity`, live — §8.8)
4. ~~Remove the pre-filled demo credentials from `app/page.js`~~ ✅ 5 Dec 2026
5. Rewrite `README.md` to describe the real system
6. Delete the stray `backend/package.json`, `package-lock.json`, `node_modules/`

**Short term (days)**

7. Extract one shared threshold module imported by both `detection.py` and
   `live.py`
8. Either wire `detection_config.py` in properly or delete it — a config file
   that disagrees with reality is worse than none
9. Fix the NLP confidence formula (§4.19) before measuring anything
10. Decide whether `log_collector.py` is kept; if so, add a translation layer to
    the canonical schema

**499B scope (weeks)**

11. **Per-IP aggregation benchmark** — re-run §5.3 with per-source-IP features
    instead of per-flow. Either outcome is a genuine finding
12. **Log shipper agent** — the real path to live detection in a customer
    environment
13. **Per-customer API keys + one Docker stack per customer** — required before
    onboarding a second organisation (a single shared `INGEST_API_KEY` exists)
14. **Wazuh connector** — build on `log_collector.WazuhConnector`; inherit
    Wazuh's detection maturity instead of competing with it
15. **Field pilots** — the 2026 literature identifies *deployment realism* as the
    field's weakest point. Three to five real organisations would be a genuine
    research contribution

---

### 8.8 December 2026 security and correctness pass (CSE 499B)

Each change was tested before commit: syntax checks, the backend run against a
copy of the real database, attack attempts against each fix, and a manual check
in the running app.

| # | Date | Change | Files | Why it mattered |
|---|---|---|---|---|
| 1 | 5 Dec | `.gitignore` repaired; database and `.backup` files untracked | `.gitignore` | The dev database with password hashes was going to GitHub |
| 2 | 5 Dec | Login required on `/logs/count`, `/alerts`, `/alerts/{id}/explain`; demo credentials removed from the login page; dashboard sends the token | `main.py`, `app/page.js`, `app/dashboard/page.js` | Anyone could read every alert without logging in |
| 3 | 5 Dec | PDF report verified with real data (no code change) | — | MVP feature 6 confirmed working |
| 4 | 5 Dec | `detected_at` = log time of the attack's first event, not the detection-run time; `/alerts` returns it | `detection.py`, `ai_engine.py`, `main.py` | All 25 alerts had one identical timestamp; timelines were flat; ledger re-recorded every alert on each run. Detection results unchanged |
| 5 | 5 Dec | Login required on all `/incidents` and `/integrity` routes (router level); Integrity page sends the token | `incidents.py`, `ledger.py`, `app/integrity/page.js` | Anyone could write to the evidence chain or read incidents |
| 6 | 6 Dec | `SECRET_KEY` loaded from `.env`; hard-coded fallback removed; random key + warning if missing | `auth.py`, `requirements.txt` | Local runs were signing tokens with a key published on GitHub (forgeable logins) |
| 7 | 7 Dec | `X-API-Key` on `/ingest/stream` and `/ingest/reset` (fail closed); login token as first WebSocket message; 1000-event and field-length limits | `live.py`, `app/live/page.js`, `docker-compose.yml` | Anyone could inject fake attacks, wipe the live window or watch alerts |
| 8 | 7 Dec | New Incidents page (alerts → incidents → %, 15 min/1 h/6 h windows, timelines) | `app/incidents/*`, `NavBar.js` | The correlation result had no screen |
| 9 | 7 Dec | All data in PDFs escaped (`_safe()`); log-time column and period; CSE 499B; web pages labelled as pages with correct advice; table widths | `report.py`, `explain.py`, `detection.py` | One `<` in a username crashed the report; injected links and markup appeared in it; "lock account '/wp-login.php'" was wrong advice |
| 10 | 10 Dec | This documentation brought up to date | this file | Docs and code disagreed |

**Open routes after this pass:** `/`, `/health`, `/auth/login`, `/auth/register`
— intentionally public. Every other route needs a login token or, for machine
ingest, the API key.

## Appendix — Related documents

| File | Contents |
|---|---|
| `PROJECT_CONTEXT.md` | Project history and architecture summary |
| `DEPLOYMENT_AND_INTEGRATION.md` | Six deployment models, the username problem, multi-tenancy |
| `TEAMMATE_SETUP.md` | How to run the project |
| `LIVE_DETECTION_BACKEND_REPORT.md` | Teammate's 499B backend report |
| `eval/results/baseline.json` | Measured AIT evaluation results |
| `backend/benchmark_results.md` | Measured CIC-IDS2017 results |
