# Firmware Playground

A firmware reverse-engineering and analysis workbench. You import a firmware image into a project, and the workbench turns it into structured, navigable artifacts.

Status: Phase 1 (foundation). See [`Roadmap.md`](Roadmap.md) for what is built and what is still to come. The design is in [`docs/SOFTWARE_DESIGN_SPECIFICATION.md`](docs/SOFTWARE_DESIGN_SPECIFICATION.md) (v1.1).

## Layout

```
backend/      FastAPI API, PostgreSQL models, job runner, WebSocket feeds
frontend/     React + TypeScript UI on ENTERPRISE-UI
scripts/      vendor-enterprise-ui.sh rebuilds the ENTERPRISE-UI tarball in frontend/vendor/
assets/brand/ brand kit (icons, favicons, splash). Web copies live in frontend/public/
docs/         design specification and visual identity prompt
```

## Prerequisites

- Python 3.12 or newer
- Node.js 22.12 or newer, and npm
- PostgreSQL 14 or newer, running locally

## Quick start

### 1. Create the databases

```bash
createdb fp_dev     # application database
createdb fp_test    # test database (used by pytest)
```

The default connection is `postgresql+asyncpg://postgres:postgres@127.0.0.1:5432/fp_dev`. Override it with `FP_DATABASE_URL`.

### 2. ENTERPRISE-UI

ENTERPRISE-UI is not on npm. The frontend depends on the tarball committed at `frontend/vendor/enterprise-ui-react-0.1.0.tgz`, so nothing needs to be built for a normal setup.

To rebuild that tarball from a pinned ENTERPRISE-UI commit (needs git and network access), run:

```bash
./scripts/vendor-enterprise-ui.sh
```

Commit the new tarball when it changes.

### 3. Start the backend

```bash
cd backend
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/uvicorn app.main:create_app --factory --port 8080
```

The API is then at `http://127.0.0.1:8080/api`, and the health check is `/api/health`. The schema is brought up to date with Alembic migrations on every startup, so a fresh database needs no manual step.

### 4. Start the frontend

In a second terminal:

```bash
cd frontend
npm install
npm run dev
```

Open `http://127.0.0.1:5173`. Vite proxies `/api` and `/ws` to the backend on port 8080.

## Configuration

Backend settings are read from environment variables, or from a `.env` file in `backend/`:

| Variable | Default | Meaning |
| --- | --- | --- |
| `FP_DATABASE_URL` | `postgresql+asyncpg://postgres:postgres@127.0.0.1:5432/fp_dev` | Application database |
| `FP_DATA_DIR` | `data` | Where project files are stored (`data/projects/<id>/...`) |
| `FP_MAX_UPLOAD_BYTES` | `536870912` (512 MiB) | Largest accepted firmware image |
| `FP_JOB_WORKERS` | `2` | Concurrent job workers |

The frontend dev server reads `FP_API_URL` (default `http://127.0.0.1:8080`) to find the backend.

## Docker

The Compose file runs the whole stack (PostgreSQL, API and web UI). The web image uses the committed ENTERPRISE-UI tarball, so no host preparation is needed:

```bash
docker compose up --build
```

Then open `http://localhost:8080`. Project data is kept in the `fpdata` volume and the database in `pgdata`. Set `FP_POSTGRES_PASSWORD` to change the database password.

The web container serves the built UI with nginx and proxies `/api` and `/ws` to the API.

## Database migrations

The schema is managed by Alembic (`backend/migrations/`). Migrations run on app startup.

To change the models, generate a revision from the `backend/` directory and review it before committing:

```bash
.venv/bin/alembic revision --autogenerate -m "describe the change"
```

Autogenerate needs an empty or current database. The `test_migrations.py` tests fail if the models and the migrations drift apart.

## Tests

Backend, against PostgreSQL (uses `fp_test` by default):

```bash
cd backend
.venv/bin/python -m pytest
```

Override the test database with `FP_TEST_DATABASE_URL`.

Frontend unit tests, typecheck and production build:

```bash
cd frontend
npm run test
npm run typecheck
npm run build
```

## API overview

| Method and path | Purpose |
| --- | --- |
| `GET /api/health` | Liveness check |
| `GET /api/projects` | List projects, newest first |
| `POST /api/projects` | Create a project (`{"name": "...", "description": "..."}`) |
| `GET /api/projects/{id}` | One project |
| `POST /api/projects/{id}/firmware?name=...` | Upload the firmware image as a raw body. Returns the artifact and its hashing job. One image per project. |
| `GET /api/projects/{id}/artifacts` | Artifacts in a project |
| `GET /api/projects/{id}/jobs` | Jobs in a project, newest first |
| `GET /api/jobs/{id}` | One job |
| `WS /ws/projects/{id}` | Stream of job updates for a project |
| `WS /ws/jobs/{id}` | Stream of updates for one job, starting with its current state |

Each WebSocket message is JSON: `{"type": "job", "job": {...}}`.

## Storage

- The uploaded firmware is written to `data/projects/<id>/firmware/original.bin` and made read-only. The system never modifies it.
- Metadata (projects, artifacts, jobs) is stored in PostgreSQL. Large binaries stay on disk, as the spec requires.
- Jobs are not retried, cancelled or time-limited yet. A job that was running during a restart is marked failed.
