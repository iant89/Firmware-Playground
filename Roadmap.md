# Firmware Playground Roadmap

This file tracks implementation against the phases in
[`docs/SOFTWARE_DESIGN_SPECIFICATION.md`](docs/SOFTWARE_DESIGN_SPECIFICATION.md)
(v1.1, section 60). Keep it current as work lands. Each item is one of:

- **Done**: implemented and covered by tests or a browser check.
- **Partial**: some of it works; the gap is noted.
- **Not started**: planned, no code yet.
- **Skipped**: deliberately not done for now. The reason is given.

Last updated: 2026-12-01 (PR #2 and PR #3 merged; Docker and migrations in progress).

---

## Phase 1: Foundation

| Item | Status | Notes |
| --- | --- | --- |
| React + TypeScript frontend | Done | Vite, React 19.3.1, TypeScript 6.0.3. |
| ENTERPRISE-UI integration | Done | Consumed as the tarball committed at `frontend/vendor/`. `scripts/vendor-enterprise-ui.sh` rebuilds it from a pinned commit (`ee4e12f`). The committed tarball is Ian's build; its primary color (`#0070f2`) differs from the pinned commit (`#0067df`), so the two are not identical. |
| Python backend | Done | `backend/`, Python 3.13 in development. |
| FastAPI | Done | REST under `/api`, WebSocket under `/ws`. |
| Project management | Partial | Create, list and get. Rename, edit and delete are not started. |
| Firmware upload | Done | Raw body, streamed to disk, one firmware image per project, 413 above the size limit, 409 on a second image. |
| Artifact storage | Partial | Artifact metadata in PostgreSQL. Original image in `data/projects/<id>/firmware/original.bin`, read-only. Derived artifact files do not exist yet (no extraction in Phase 1). |
| SHA-256 hashing | Done | Computed in one streaming pass with MD5, SHA-1, entropy and MIME sniffing. Runs as the `hash-firmware` job. |
| Database | Done | PostgreSQL via SQLAlchemy 2 (async, asyncpg). Schema managed by Alembic; migrations run on startup. Migration tests check that the head matches the models. |
| Basic job system | Partial | Jobs persist in PostgreSQL. Two in-process asyncio workers. Queued jobs are requeued after a restart, and running jobs are marked failed. Not yet: retries, priorities, cancellation, timeouts, resource limits, dependencies. |
| README with run steps | Done | Root `README.md`: prerequisites, setup, run commands, configuration, tests, API overview. |
| Frontend unit tests | Done | Vitest with jsdom and Testing Library, in `frontend/src/__tests__/`. Run with `npm run test`. |
| Docker and Compose | Partial | `docker-compose.yml` runs PostgreSQL, the API (`backend/Dockerfile`) and the web UI (`frontend/Dockerfile`, nginx proxying `/api` and `/ws`). Compose config validates. Images are not built in this environment (no Docker daemon here); see Open. |
| WebSocket progress | Done | `/ws/projects/{id}` streams every job update for a project. `/ws/jobs/{id}` streams one job, starting with its current state. Progress is published at 4 Hz at most. |
| Brand assets | Done | Full kit kept in `assets/brand/` (masters, `.ico`, `.icns`, PNG sizes, favicons, manifest, 4K and 1080p splash). Web-facing files are copied into `frontend/public/`. |
| Favicons and web manifest | Done | Linked from `frontend/index.html`. `site.webmanifest` served from the site root. |
| Sidebar branding | Done | Icon shown in the application header. |
| Loading splash | Done | Shown at startup for at least 1.2 s, until the first API call returns, then fades out. Uses the 1080p image, with 4K offered through `srcset`. |

Phase 1 checks:

- Backend: 15 pytest tests against PostgreSQL 16 (upload, hashing against `hashlib`, size and empty-body rejection, second-upload conflict, read-only original, WebSocket feeds, restart persistence, hashing unit tests).
- Frontend: 16 Vitest tests (formatting helpers, API client error handling, splash timing, job feed merge and reconnect). Typecheck and production build pass.
- End-to-end browser run: create a project, upload a firmware image, and see a SHA-256 that matches a local hash. Mobile layout has no horizontal scroll.

Verified for the Docker path:

- The backend's pinned `requirements.txt` installs into a clean venv, migrations apply to a fresh database at startup, and an upload runs the hashing job to completion. This was done with the files the Dockerfile copies, outside Docker.
- `npm ci` from the lockfile and the production build pass in a clean copy of the frontend.
- The committed ENTERPRISE-UI tarball installs and builds the frontend; all 16 frontend tests pass with it.

Open for Phase 1:

- Build the two images with `docker compose up --build` and check the stack end to end. No Docker daemon is available in the development container, so this has not been run. The web image uses the committed ENTERPRISE-UI tarball, so no host step is needed.
- Splash image is served from `public/` and is not part of the JS bundle. The 4K file is about 3 MB, so check page weight before wider use.

Resolved:

- Progress bar fill. One screenshot showed the fill at about 40% beside a 100% label. The fill animates its width (`--eui-duration-slow`), and that screenshot was taken during the animation. A steady-state browser check reads 100% both as set and as rendered. No code change was needed.

---

## Phase 2: Firmware Discovery

| Item | Status | Notes |
| --- | --- | --- |
| Custom signature engine | Not started | Skipped from Phase 1 by spec v1.1. The earlier Rust-based scanner was removed with the Rust backend. |
| Binwalk integration | Not started | |
| Firmware structure detection | Not started | |
| Recursive extraction | Not started | |
| Filesystem explorer | Not started | |
| Artifact model | Partial | Fields and `parent_id` exist. Relationship queries and child listing do not. |
| Artifact relationships | Not started | |

## Phase 3: Binary Analysis

| Item | Status | Notes |
| --- | --- | --- |
| LIEF | Not started | |
| pyelftools | Not started | |
| Architecture detection | Not started | |
| ELF analyzer | Not started | |
| Strings analyzer | Not started | |
| Hex viewer | Not started | |
| Entropy analyzer | Not started | Whole-file entropy exists from Phase 1. Windowed entropy is not started. |
| Binary metadata | Not started | |

## Phase 4: Reverse Engineering

| Item | Status | Notes |
| --- | --- | --- |
| Capstone | Not started | |
| Disassembly viewer | Not started | |
| Ghidra integration | Not started | |
| Decompiled code viewer | Not started | |
| Function browser | Not started | |
| Symbol browser | Not started | |
| Cross references | Not started | |

## Phase 5: Intelligence

| Item | Status | Notes |
| --- | --- | --- |
| YARA | Not started | |
| Findings | Not started | |
| Configuration analyzer | Not started | |
| Web application analyzer | Not started | |
| Artifact graph | Not started | |
| Global search | Not started | |

## Phase 6: Comparison

| Item | Status | Notes |
| --- | --- | --- |
| Firmware diff | Not started | |
| Binary diff | Not started | |
| Function diff | Not started | |
| Filesystem diff | Not started | |
| Analysis comparison | Not started | |

## Phase 7: Advanced Research

| Item | Status | Notes |
| --- | --- | --- |
| QEMU | Not started | |
| Firmware emulation | Not started | |
| Dynamic analysis | Not started | |
| GDB | Not started | |
| Syscall tracing | Not started | |
| Symbolic execution | Not started | |
| Vulnerability detection | Not started | |

## Phase 8: Performance

| Item | Status | Notes |
| --- | --- | --- |
| Profile CPU-heavy operations | Not started | Only after profiling, per spec. |
| Rust components via PyO3 | Skipped | Deferred until profiling shows a bottleneck. Spec v1.1 makes Rust optional. |
| Benchmark against Python | Not started | |

---

## Skipped and changed decisions

- **Rust backend removed.** The first Phase 1 draft used Rust (axum). Spec v1.1 moved the backend to Python and FastAPI and makes Rust an optional later step in Phase 8. The Rust crates were deleted from this branch.
- **Signature scanner moved to Phase 2.** Spec v1.1 Phase 1 does not include it. The Rust version was removed with the Rust backend.
- **Rescan endpoint removed.** It depended on the signature scanner, which is now in Phase 2. It comes back with that work.
- **Redis or another external queue not used.** Spec 32 allows the implementation to be chosen during development. The in-process queue keeps Phase 1 small. Revisit when workers run in separate processes.
- **Ghidra, Binwalk, YARA, QEMU and other external tools.** None are installed or wired up yet. Their phases come later, so nothing has been skipped there.
