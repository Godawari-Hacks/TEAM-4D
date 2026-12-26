# CYBERCHINO NEPAL

A Nepal-focused cybersecurity and digital safety platform. The public site includes a Scam DNA synthetic archive, moderated demo report intake, a safety toolkit interface, and three fixed demo workspaces. No automated detection engine or production authentication is connected.

## Structure

```text
frontend/                 React + TypeScript + Vite + Tailwind CSS
  src/
    components/           Shared landing and API status components
    lib/                  API client
    styles/               Design tokens and global styles
backend/                  Separate FastAPI application
  app/
    api/                  HTTP routes
    core/                 Environment-backed configuration
    db/                   Existing engine, session factory, and SQLAlchemy models
  alembic/                Versioned database migrations and Supabase RLS policies
  alembic.ini             Alembic configuration (reads DATABASE_URL from settings)
docker-compose.yml        Local PostgreSQL service and persistent volume
.env.example              Safe local configuration template
```

## Prerequisites

- Node.js 20.19+ or 22.12+ and npm
- Python 3.11+
- Docker Desktop or Docker Engine with Compose (for PostgreSQL)

The frontend and backend can be run independently. Only PostgreSQL requires Docker.

## Configure environment

From the repository root, copy `.env.example` to `backend/.env` for local backend development. The demo credentials in that file are local development values; use a new random `DEMO_SESSION_SECRET` outside a private local demo. Keep `DEMO_MODE=false` and `APP_ENVIRONMENT=production` in production. The frontend has its own `frontend/.env.example`; copy that to `frontend/.env` if you need a non-default API address. Vite exposes only variables prefixed with `VITE_`; demo passwords and database credentials are never sent to the browser.

## Start PostgreSQL

```sh
docker compose up -d db
docker compose ps
```

The named `postgres_data` volume keeps database files between container restarts. To stop the service without deleting data, run `docker compose down`. Avoid `docker compose down -v` unless you intend to remove the stored database.

## Run the backend

In a terminal from the repository root:

```sh
cd backend
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# macOS/Linux: source .venv/bin/activate
python -m pip install -r requirements.txt
# Copy the root .env to backend/.env, or set the variables in your shell.
uvicorn app.main:app --reload
```

The backend listens at `http://127.0.0.1:8000`. Its health endpoint is `GET /api/health`; interactive API docs are at `/docs`. The existing `DATABASE_URL` setting supplies the SQLAlchemy engine and Alembic. Demo login is separate from Supabase authentication, uses an HttpOnly signed expiring cookie, and is disabled outside development/local/test environments. Demo profiles, dashboard histories, and report submissions are isolated in memory and reset when the backend restarts. No database migration is needed or applied for this demo flow.

Judge demo credentials are configured only in `backend/.env`:

| Username | Password |
| --- | --- |
| `aayush` | `aayush123` |
| `sakshyam` | `sakshyam123` |
| `sujal` | `sujal123` |

Select a username on `/login`, enter its password, and click **Login**. All three use the same dashboard route with separate synthetic histories. There is no registration, password reset, or email verification.

The floating Digital Safety Assistant uses the OpenAI Responses API when `AI_API_KEY` is configured in `backend/.env`. Set `AI_PROVIDER=openai`, `AI_MODEL` to a model available to your API account, and `AI_API_KEY` to a server-side API key, then restart FastAPI. Without a key, the assistant clearly labels its curated Nepal safety fallback; conversations are kept in browser memory only and are not stored in PostgreSQL.

## Database foundation and migrations

The initial migration creates profile, private analysis, community report, Scam DNA, deepfake metadata, saved result, and report review tables. It enables Row Level Security and grants Supabase API roles only the narrow operations described by the policies. Public report reads omit reporter IDs and evidence metadata. The `service_role` remains server-side only. Demo login does not query these tables; do not infer that FastAPI's owner/service connection automatically inherits RLS.

Supabase applies RLS identity through the JWT request context: PostgREST sets the database role and JWT claims, and `auth.uid()` reads the verified subject. The current FastAPI SQLAlchemy engine connects using `DATABASE_URL`; it does not automatically inherit a browser user's Supabase JWT, so these policies do not automatically constrain SQL issued through that connection. There are currently no authenticated data routes. Before adding them, verify Supabase JWTs and either set the authenticated role and transaction-local claims on each database transaction, or enforce ownership and admin authorization in the backend. Never trust a client-supplied user ID, and treat a database-owner or `service_role` connection as RLS-bypassing.

After configuring `backend/.env` with the intended Supabase `DATABASE_URL`, inspect the migration and target before applying it. The migration has not been applied by this setup:

```sh
cd backend
python -m pip install -r requirements.txt
python -m alembic history
python -m alembic upgrade head
```

Use a database backup and a migration-capable Supabase connection for a hosted deployment. The initial migration intentionally refuses automatic downgrade to prevent dropping user data. Uploaded media is represented by storage paths and metadata only; binary files are not stored in PostgreSQL.

## Run the frontend

In another terminal from the repository root:

```sh
cd frontend
npm install
npm run dev
```

Vite serves the landing page at `http://localhost:5173`. It checks the actual health endpoint at the base URL in `VITE_API_BASE_URL` (default `http://127.0.0.1:8000`) and shows loading, connected, or disconnected state. No database access or credentials are included in the frontend.

## Build and verification

```sh
# Frontend
cd frontend
npm run build
npm run lint

# Backend (from backend/, with its virtual environment active)
python -m compileall -q app
python -c "from app.main import app; from app.db import models; print(app.title)"
python -m alembic upgrade head --sql
python -m uvicorn app.main:app --port 8000
# In another terminal:
curl http://127.0.0.1:8000/api/health
```

## Design foundation

The landing screen uses a compact dark navy palette, semantic CSS color and spacing tokens, system font fallbacks, responsive layout, Lucide icons, visible keyboard focus, and a reduced-motion-aware GSAP entrance. The backend status is the only live state shown; the landing screen contains no invented metrics, alerts, or detection behavior.
