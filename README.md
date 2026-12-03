# Firmware Playground

A firmware reverse-engineering and analysis workbench. You import a firmware image into a project, and the workbench turns it into structured, navigable artifacts.

Status: Phase 5 (intelligence). See [`Roadmap.md`](Roadmap.md) for what is built and what is still to come. The design is in [`docs/SOFTWARE_DESIGN_SPECIFICATION.md`](docs/SOFTWARE_DESIGN_SPECIFICATION.md) (v1.1).

## Layout

```
backend/      FastAPI API, PostgreSQL models, job runner, WebSocket feeds,
              firmware discovery (app/discovery), binary analyzers (app/analysis)
              and tool providers (app/tools)
frontend/     React + TypeScript UI on ENTERPRISE-UI
scripts/      install.sh installs the whole stack on a Linux server; vendor-enterprise-ui.sh
              rebuilds the ENTERPRISE-UI tarball in frontend/vendor/
assets/brand/ brand kit (icons, favicons, splash). Web copies live in frontend/public/
docs/         design specification and visual identity prompt
```

## Install on a Linux server

`scripts/install.sh` installs Firmware Playground natively with everything it needs: system packages, Python 3.12+, Node.js 22.12+ (a private copy under the install directory when the system one is too old), PostgreSQL with its own role and database, the backend virtual environment, the production frontend build, an nginx site for the web UI and a systemd service for the API.

```bash
git clone https://github.com/iant89/Firmware-Playground.git
cd Firmware-Playground
sudo ./scripts/install.sh
```

Then open `http://<host>:8000`. Common options:

| Option | Meaning |
| --- | --- |
| `--with-binwalk` | Also install Binwalk and the extractors it calls |
| `--with-ghidra --ghidra-url URL --ghidra-sha256 HASH` | Also install Ghidra (and a JDK 21) from a release zip, checked against its SHA-256 |
| `--web-port PORT` / `--api-port PORT` | Port nginx serves the UI on (default 8000) and local API port (default 8080) |
| `--prefix DIR` / `--data-dir DIR` | Install directory (default `/opt/firmware-playground`) and data directory (default `/var/lib/firmware-playground`) |
| `--ref REF` | Clone this branch or tag instead of using the checkout the script is in |
| `--no-nginx` / `--no-service` | Skip the web server or the API service |
| `-y` | Do not ask for confirmation |

Run `./scripts/install.sh --help` for the full list. Running it again upgrades in place and keeps the data, the database and its credentials. Settings go in `/etc/firmware-playground/firmware-playground.env` (the `FP_*` variables below); restart with `systemctl restart firmware-playground`. Every run writes a full log to `/var/log/firmware-playground/`.

It supports apt (Debian, Ubuntu), dnf (Fedora, RHEL), pacman (Arch) and zypper (openSUSE). The distribution must offer Python 3.12 or newer; on Ubuntu releases older than 24.04 the installer adds the deadsnakes PPA for it. Debian 12 ships Python 3.11, so use Debian 13 or Docker there.

## Prerequisites

- Python 3.12 or newer
- Node.js 22.12 or newer, and npm
- PostgreSQL 14 or newer, running locally
- Optional: Binwalk (2.x or 3.x) on `PATH`. Without it, JFFS2, CramFS, ext, UBI and 7-Zip
  contents are detected but not extracted; everything else works.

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
| `FP_AUTO_DISCOVERY` | `true` | Run discovery automatically after an upload is hashed |
| `FP_DISCOVERY_MAX_DEPTH` | `8` | Default extraction depth (0 to 32; can be set per run) |
| `FP_DISCOVERY_MAX_ARTIFACTS` | `20000` | Most artifacts one discovery run may create |
| `FP_DISCOVERY_MAX_BYTES` | `2147483648` (2 GiB) | Most bytes one discovery run may extract |
| `FP_DISCOVERY_TIMEOUT_S` | `1800` | Wall-clock budget for one discovery run |
| `FP_EXTRACTOR_MEMORY_BYTES` | `1073741824` (1 GiB) | Memory limit for each extractor process |
| `FP_EXTRACTOR_CPU_S` | `120` | CPU-time limit for each extractor process |
| `FP_EXTRACTOR_WALL_S` | `300` | Wall-clock limit for each extractor process |
| `FP_EXTRACTOR_MAX_FILE_BYTES` | `536870912` (512 MiB) | Largest single extracted file; larger ones are truncated |
| `FP_SIGNATURES_DIR` | unset | Directory of extra `*.yaml` signature files (same format as `backend/app/discovery/signatures.yaml`) |
| `FP_BINWALK_ENABLED` | `true` | Use Binwalk when it is installed |
| `FP_BINWALK_EXTRACT` | `true` | Let Binwalk extract formats the native extractors cannot |
| `FP_BINWALK_PATH` | unset | Binwalk executable, if not `binwalk` on `PATH` |
| `FP_AUTO_ANALYSIS` | `true` | Run the analysis plan automatically after discovery |
| `FP_ANALYSIS_MEMORY_BYTES` | `2147483648` (2 GiB) | Memory limit for each analysis worker process |
| `FP_ANALYSIS_CPU_S` | `120` | CPU-time budget per analysis task |
| `FP_ANALYSIS_TASK_TIMEOUT_S` | `180` | Wall-clock limit per analysis task; the worker is killed and the next task gets a fresh one |
| `FP_ANALYSIS_MAX_RESULT_BYTES` | `67108864` (64 MiB) | Largest result one analyzer may return |
| `FP_ANALYSIS_AUTO_MAX_ARTIFACTS` | `5000` | Most analyzer runs the automatic plan schedules for extracted files |
| `FP_GHIDRA_ENABLED` | `true` | Use Ghidra when it is installed |
| `FP_GHIDRA_INSTALL_DIR` | unset | Ghidra directory. Otherwise `GHIDRA_INSTALL_DIR`, `analyzeHeadless` on `PATH`, then `/opt/ghidra` |
| `FP_GHIDRA_JAVA_HOME` | unset | JDK 21 for Ghidra, if not the one on `PATH` |
| `FP_GHIDRA_WORKERS` | `1` | Concurrent Ghidra jobs (a separate lane, so Ghidra never blocks other jobs) |
| `FP_GHIDRA_MAX_MEMORY` | `2G` | Java heap for each Ghidra run |
| `FP_GHIDRA_CPUS` | `2` | Analysis threads per Ghidra run |
| `FP_GHIDRA_TIMEOUT_S` | `1800` | Wall-clock limit per Ghidra run; the whole process group is killed |
| `FP_GHIDRA_ANALYSIS_TIMEOUT_S` | `1200` | Ghidra's own auto-analysis time limit per file |
| `FP_GHIDRA_MAX_OUTPUT_BYTES` | `268435456` (256 MiB) | Largest export Ghidra may write |
| `FP_GHIDRA_AUTO` | `false` | Run Ghidra automatically on ELF executables after discovery (slow) |
| `FP_GHIDRA_AUTO_MAX` | `25` | Most files the automatic plan sends to Ghidra |
| `FP_COMPARE_MAX_BINARIES` | `50` | Most modified ELF files a comparison diffs by function automatically; the rest run when opened |
| `FP_COMPARE_MAX_FILE_BYTES` | `1073741824` (1 GiB) | Largest file the binary diff will read |
| `FP_RESEARCH_ENABLED` | `true` | Offer emulation through the research worker |
| `FP_RESEARCH_SPOOL` | `<data dir>/research-spool` | Directory shared with the research worker (the only thing they share) |
| `FP_RESEARCH_WORKERS` | `1` | Concurrent research jobs (their own lane) |
| `FP_RESEARCH_HEARTBEAT_MAX_AGE_S` | `15` | A worker silent for longer is treated as stopped |
| `FP_RESEARCH_EMULATE_TIMEOUT_S` | `30` | Default time limit for one emulation run |
| `FP_RESEARCH_EMULATE_MAX_TIMEOUT_S` | `600` | Largest time limit a user may ask for |
| `FP_RESEARCH_MEMORY_BYTES` | `1073741824` (1 GiB) | Data-segment limit for the emulated program (QEMU) |
| `FP_RESEARCH_ROOTFS_MAX_ENTRIES` | `50000` | Most entries copied into an emulated root filesystem |
| `FP_RESEARCH_ROOTFS_MAX_BYTES` | `1073741824` (1 GiB) | Most bytes copied into an emulated root filesystem |
| `FP_RESEARCH_MAX_RESULT_BYTES` | `67108864` (64 MiB) | Largest result the API accepts from the worker |
| `FP_RESEARCH_TRACE_EVENTS` | `20000` | Syscall events kept per run (counts and the behaviour summary cover all of them) |

The frontend dev server reads `FP_API_URL` (default `http://127.0.0.1:8080`) to find the backend.

## Docker

The Compose file runs the whole stack (PostgreSQL, API and web UI). The web image uses the committed ENTERPRISE-UI tarball, so no host preparation is needed:

```bash
docker compose up --build
```

Then open `http://localhost:8080`. Project data is kept in the `fpdata` volume and the database in `pgdata`. Set `FP_POSTGRES_PASSWORD` to change the database password.

Binwalk is not in the API image by default. To include Debian's Binwalk and the extractors it calls:

```bash
FP_WITH_BINWALK=true docker compose up --build
```

Ghidra is not in the API image by default either. To include it with a headless JDK 21, pass a release zip from the [Ghidra releases page](https://github.com/NationalSecurityAgency/ghidra/releases) and its SHA-256 (the build checks it):

```bash
FP_WITH_GHIDRA=true FP_GHIDRA_URL=https://github.com/.../ghidra_<version>_PUBLIC_<date>.zip \
  FP_GHIDRA_SHA256=<sha256 from the release page> docker compose up --build
```

The research worker (Phase 7: emulation and GDB) is a separate container in the `research` profile. It runs with no network, a read-only root filesystem, no capabilities, `no-new-privileges`, a non-root user, memory, CPU and process limits, and without the project data volume:

```bash
docker compose --profile research up --build
```

Without it the rest of the app works, and the Research tab says the worker is not running.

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
| `GET /api/projects/{id}/artifacts` | Artifacts in a project. Filters: `parent_id`, `file_type`, `kind`, `limit`, `offset` |
| `GET /api/projects/{id}/artifacts/{aid}` | One artifact with its ancestors, the extraction that produced it, and its relationships |
| `GET /api/projects/{id}/artifacts/{aid}/children` | Direct children (directories first), each with a child count |
| `GET /api/projects/{id}/artifacts/{aid}/content?offset=&length=` | Raw bytes, at most 1 MiB per request, served as an attachment |
| `GET /api/projects/{id}/filesystem` | Extracted filesystems and archives (roots of the explorer) |
| `POST /api/projects/{id}/discovery` | Re-run discovery (`{"max_depth": 8}`). Replaces earlier results |
| `GET /api/projects/{id}/signatures` | Signature hits in the firmware (or `?artifact_id=`) |
| `GET /api/projects/{id}/extractions` | Extraction provenance records |
| `GET /api/projects/{id}/relationships` | Artifact relationships. Filters: `artifact_id`, `kind` |
| `GET /api/tools` | Installed analysis tools and versions |
| `GET /api/analyzers` | Analyzers with their capabilities: supported types, what they produce, versions, configuration |
| `GET /api/projects/{id}/artifacts/{aid}/analysis` | Analyzers that can process this artifact, and its existing results |
| `POST /api/projects/{id}/artifacts/{aid}/analysis` | Run analyzers (`{"analyzers": ["entropy"], "config": {"entropy": {"window": 1024}}, "force": false}`). Cached results are reused unless `force` |
| `GET /api/projects/{id}/artifacts/{aid}/analysis/{analyzer}` | The latest result with its provenance (`stale` when the analyzer or tool version changed) |
| `GET /api/projects/{id}/analysis?analyzer=` | One analyzer's results across the project (default `elf-analyzer`) |
| `GET /api/projects/{id}/artifacts/{aid}/code` | Code overview: architecture, regions, counts, and which providers (Capstone, Ghidra) have results or are available |
| `GET /api/projects/{id}/artifacts/{aid}/code/functions?q=&kind=&sort=&offset=&limit=` | Function browser, filtered and paged by the server |
| `GET /api/projects/{id}/artifacts/{aid}/code/function?address=` | One function: basic blocks, callers, callees, strings and data it uses |
| `GET /api/projects/{id}/artifacts/{aid}/code/symbols?q=&kind=` | Symbols, imports and labels |
| `GET /api/projects/{id}/artifacts/{aid}/code/xrefs?address=&direction=to\|from` | Cross references to or from an address |
| `GET /api/projects/{id}/artifacts/{aid}/code/listing?address=` | Disassembly of the function containing an address (or a window around it), with labels, targets, data references and file offsets |
| `GET /api/projects/{id}/artifacts/{aid}/code/decompiled?address=` | Ghidra's C for the function containing an address, with linked names |
| `GET /api/projects/{id}/artifacts/{aid}/strings` | Strings, paged. Filters: `q`, `category`, `encoding`, `section`, `offset`, `limit` |
| `GET /api/projects/{id}/artifacts/{aid}/search?pattern=&mode=` | Hex viewer search. `mode` is `hex`, `text`, `text-i` or `utf16` |
| `GET /api/projects/{id}/artifacts/{aid}/boundaries` | Layout regions, child artifacts and ELF sections, for the hex viewer |
| `GET`, `POST /api/projects/{id}/artifacts/{aid}/annotations` | Hex viewer bookmarks and annotations |
| `PATCH`, `DELETE /api/projects/{id}/annotations/{nid}` | Edit or remove one |
| `GET /api/projects/{id}/findings` | Findings across the project, most severe first. Filters: `severity` (repeatable), `source` (repeatable), `artifact_id`, `category_prefix` (repeatable, for example `dynamic:`), `q`, `offset`, `limit`. Includes counts by severity and source |
| `GET /api/projects/{id}/findings/{fid}` | One finding with its location |
| `GET /api/yara` | Whether YARA is installed, its version, and the built-in and custom rules |
| `POST /api/yara/rules` | Import a custom rule file (`{"name": "...", "source": "rule ..."}`). Checked by compiling it; `include` is refused |
| `PATCH`, `DELETE /api/yara/rules/{rid}` | Enable, disable, rename, edit or remove a custom rule file |
| `POST /api/projects/{id}/artifacts/{aid}/yara` | Scan one artifact, or everything inside it (`{"recursive": true, "force": false}`) |
| `GET /api/projects/{id}/yara/matches?download=true` | All YARA matches in the project, as JSON |
| `GET /api/projects/{id}/search?q=&kind=&limit=` | Global search over artifacts, paths, strings, URLs, IPs, symbols, functions, decompiled code, config values, web endpoints, findings and YARA rules, grouped by kind |
| `GET /api/projects/{id}/graph?focus=&limit=` | Artifact graph: an overview, or one artifact with its neighbours, relationships, YARA rules and functions |
| `GET`, `POST /api/comparisons` | List comparisons, or start one (`{"base_project_id": "...", "target_project_id": "...", "name": "..."}`) |
| `GET`, `DELETE /api/comparisons/{cid}` | One comparison (with `stale` when either project has newer results), or remove it |
| `POST /api/comparisons/{cid}/run` | Run again (`{"force": true}` recomputes instead of reusing a stored result) |
| `GET /api/comparisons/{cid}/overview` | Metrics, image hashes, layout changes and reproducibility details |
| `GET /api/comparisons/{cid}/files?status=&q=&type=&offset=&limit=` | Changed files with their status (added, removed, modified, moved, metadata; `unchanged` on request) |
| `GET /api/comparisons/{cid}/regions` | Changed regions of the two images |
| `GET /api/comparisons/{cid}/functions` and `/functions/diff?a=&b=&status=&q=` | Function diff summary per binary, and one binary's functions |
| `GET /api/comparisons/{cid}/strings?change=added\|removed` | Strings added or removed in the image |
| `GET /api/comparisons/{cid}/analysis` | Config, ELF and web changes |
| `GET /api/comparisons/{cid}/findings?change=new\|resolved&severity=` | New and resolved findings |
| `POST /api/comparisons/{cid}/pairs`, `GET /api/comparisons/{cid}/pairs/{a_id}/{b_id}` | Diff one pair of files (binary, text and function diff) on demand, and read the result |
| `GET /api/research/status` | Research worker heartbeat: isolation checks, tools (QEMU, GDB), and whether emulation and GDB can start |
| `GET /api/projects/{id}/artifacts/{aid}/research/context` | Where an ELF file would run: its root filesystem and its path inside it |
| `POST /api/projects/{id}/artifacts/{aid}/research/emulate` | Run an ELF file under QEMU in the research worker (`args`, `env`, `stdin` or `stdin_hex`, `timeout_s`, `strace`, `gdb: {breakpoints, max_stops}`, `use_rootfs`, `rootfs_artifact_id`). 409 while the worker is missing or not isolated |
| `GET /api/projects/{id}/research/runs?artifact_id=` | Emulation runs, newest first |
| `GET /api/projects/{id}/research/runs/{rid}` | One run with its result: output, behaviour summary, GDB stops |
| `GET /api/projects/{id}/research/runs/{rid}/syscalls?name=&q=&failed=` | The run's system calls, filtered and paged |
| `POST /api/projects/{id}/research/runs/{rid}/cancel` | Cancel a queued or running run |
| `GET /api/projects/{id}/jobs` | Jobs in a project, newest first |
| `GET /api/jobs/{id}` | One job |
| `WS /ws/projects/{id}` | Stream of job updates for a project |
| `WS /ws/jobs/{id}` | Stream of updates for one job, starting with its current state |

Each WebSocket message is JSON: `{"type": "job", "job": {...}}`.

## Firmware discovery

After an upload is hashed, a `discover-firmware` job runs:

1. The **signature engine** scans the image with the signatures in `backend/app/discovery/signatures.yaml` (plus any in `FP_SIGNATURES_DIR`). Each match is validated by a header parser, so random bytes that happen to look like a magic number are dropped.
2. **Structure detection** turns the hits into a layout: structures, padding (erased flash or zero fill) and unknown data.
3. Each structure is **carved** into its own artifact and **extracted**. Native extractors handle gzip, xz, LZMA, bzip2, tar, ZIP, CPIO, SquashFS 4 (gzip/xz), uImage and TRX. Binwalk, when installed, adds its own scan results and extracts formats the native code cannot.
4. Everything extracted is identified and, if it is another container, extracted again, up to the configured depth.

Every extraction records its parent, source offset and size, tool and version, status and the artifacts it produced. Artifacts are linked by `CONTAINS`, `EXTRACTED_FROM`, `DERIVED_FROM` and `REFERENCES` (symlinks and hardlinks) relationships.

Firmware is treated as hostile input:

- Extractors run in separate processes with memory, CPU-time, file-size and open-file limits and a wall-clock timeout. Binwalk runs under the same limits.
- Paths from archives are only stored as text. Extracted bytes are stored by SHA-256 under `data/projects/<id>/artifacts/`, so a hostile name such as `../../etc/passwd` cannot write outside the project. Symlinks are recorded, never created or followed.
- Recursion stops at the depth limit. Content that repeats an ancestor is not expanded again, and identical content is expanded once.
- Per-file, per-run byte and artifact limits stop decompression bombs.

## Binary analysis

After discovery, an `analyze-firmware` job runs the automatic analysis plan (spec section 54): binary metadata, entropy and strings on the firmware image, the ELF analyzer on every extracted ELF file, and binary metadata on other executables and unidentified binaries. Every other analyzer can be run on any artifact from its tab in the UI (section 55).

| Analyzer | Runs on | Produces |
| --- | --- | --- |
| `binary-metadata` | anything | Format at offset 0, CPU architecture (from headers, else from instruction idioms, with a confidence), image and SQLite headers, PE headers (LIEF), byte statistics |
| `elf-analyzer` | ELF | Architecture, ABI, endianness, bits, type, entry point, sections, segments, symbols, dynamic symbols, imports, exports, dependencies, relocations, dynamic entries, hardening flags. LIEF parses; pyelftools cross-checks the header and supplies the debug-info and symbol-table checks |
| `strings` | anything | ASCII, UTF-8 and UTF-16 strings, each tagged with its ELF section and categories (URL, domain, IPv4, IPv6, email, path, shell command, username, possible password, API key, certificate, private key, version), plus deduplicated findings |
| `entropy` | anything | Windowed Shannon entropy and classified regions. Window size is configurable |
| `sqlite-viewer` | DATABASE | Tables, schema and the first 200 rows of each table |

Analyzers run in a separate worker process with memory and CPU limits, a scrubbed environment and a per-task timeout, like the extractors. A crash or hang fails only that task. The SQLite viewer opens a private read-only copy with untrusted schema features off, and never runs views or triggers.

Results are cached by content SHA-256, analyzer, analyzer version, tool versions and configuration (sections 50 and 51) in `data/cache/analysis/`, shared by all projects. Identical files are analyzed once. Each result row records the tool and versions, configuration, input hash, times, exit code and output hash. A result made by an older analyzer or tool version is reported as `stale`.

The UI shows these as tabs on each artifact (Files tab) and on the firmware image itself (Binary analysis tab): a viewer where one fits (text, JSON, image, SQLite), Hex, ELF, Strings, Entropy and Metadata. The Binaries tab lists every ELF file with its architecture, ABI, type and dependencies. Offsets in every view open the hex viewer, which has search, jump to offset, selection, bookmarks and annotations, a data inspector with both byte orders, an entropy strip and shaded artifact boundaries. The hex viewer is read-only.

## Reverse engineering

Two analyzers produce code views (spec sections 15 and 16). Both use the same caching and provenance as the other analyzers, and every code endpoint takes `source=auto|disassembly|ghidra` (auto prefers Ghidra when it has a result).

| Analyzer | Runs on | Produces |
| --- | --- | --- |
| `disassembly` | ELF (automatically), raw binaries and firmware (on demand, with an architecture and base address) | Capstone recursive-descent disassembly: functions, basic blocks, calls, imports (`name@plt`, `name@got`), symbols, strings and cross references. It follows ARM literal pools and Thumb, MIPS `$gp`/GOT calls, AArch64 `adrp` pairs and x86-64 RIP-relative addressing, and finds `main` through `__libc_start_main`. ARM, Thumb, AArch64, MIPS32/64, x86, x86-64, PowerPC, RISC-V, SuperH and SPARC |
| `ghidra` | ELF, raw binaries and firmware, on demand | Ghidra's headless analysis exported to JSON: functions, symbols, strings, cross references and decompiled C (up to `decompile_limit` functions, each with `decompile_timeout`) |

Ghidra runs `analyzeHeadless` in its own job lane (`analyze-ghidra`), one run at a time by default, in a child process with memory, CPU-time, file-size and wall-clock limits, a scrubbed environment and a throwaway project directory. When Ghidra or Java is missing, the Discovery tools list says why, the Ghidra analyzer reports itself as unavailable, and the rest of the app works without it.

The Code tab (ELF, raw binaries and firmware) has a function browser, a disassembly listing with clickable addresses, call and jump targets and data references, back and forward history, go to address, a Decompiled tab, cross references to and from any address, and a symbol browser. File offsets open the hex viewer.

## Intelligence

Phase 5 turns analysis results into findings, search entries and a graph (spec sections 20, 21, 22, 24, 42 and 45).

| Analyzer | Runs on | Produces |
| --- | --- | --- |
| `yara` | The firmware image and its executables, scripts, configuration, keys, certificates and other binaries (automatically), or any artifact on demand | Matches of the built-in rules (`backend/app/analysis/yara_rules/firmware.yar`: private keys, password hashes, credentials, telnet and bind shells, serial consoles, debug tools, weak TLS, cloud keys, remote management, certificates, UPX) and enabled custom rules, with matched strings and offsets |
| `config-analyzer` | Known config paths (passwd, shadow, group, hosts, resolv.conf, inittab, init scripts, UCI, sshd_config, BusyBox config) automatically; NVRAM and U-Boot environments found inside raw images | Parsed records and values, with findings such as empty passwords, extra UID 0 accounts, telnet without login, serial shells, secrets in UCI and U-Boot `init=/bin/sh` |
| `web-analyzer` | Each web root and its server (directories and filesystems) | Pages, scripts, CGI programs, endpoints from forms, links, JavaScript calls and server binaries, and the server's configuration |

YARA is optional. Without `yara-python`, the YARA analyzer reports itself as unavailable and everything else works. The active rule set (built-in plus enabled custom rules) is stored by its SHA-256 under `data/yara/rulesets/`, and that hash is part of the cache key, so changing the rules re-scans files and unchanged rules reuse results.

Every finding has a severity (information, notice, warning or critical), a source analyzer and the artifact it belongs to, with a location (offset, line, address or endpoint) that opens the right viewer. Findings and search entries are rebuilt whenever an analyzer saves a result, so re-running an analyzer replaces its old findings.

The project workspace has Findings, Search, Graph, Config & web and YARA tabs. The graph zooms, pans and filters by relationship, finds nodes, shows each node's relationships, and opens artifacts, functions and rules.

## Comparison

Phase 6 compares two firmware versions (spec section 23). Pick the older project as the base and the newer one as the target on the Compare page, or use "Compare with another version" on a project. A `compare-firmware` job then builds:

- a **filesystem diff**: containers are matched by name, files by path, and moves by SHA-256. Each file is added, removed, modified, moved, metadata-only or unchanged.
- a **binary diff** of the two images and of any modified file: content-defined chunking finds equal, inserted, deleted and replaced regions, with a region map and side-by-side hex.
- a **function diff** of modified ELF files from the Capstone results (Ghidra when both sides have it). Functions are matched by name, hashes with addresses masked, instruction similarity and the call graph, so stripped binaries match too.
- an **analysis comparison** of hashes, layout, strings, configuration values, ELF security flags, imports, exports and libraries, web endpoints and findings.

The diff steps run in the analysis sandbox and are cached like analyzers. A comparison is stored by its inputs (both artifact trees, the analysis results it used and the engine version), so running it again with nothing changed reuses the result. It is marked out of date when either project gets new results.

## Advanced research

Phase 7 runs firmware programs under emulation (spec sections 46 and 47). Firmware is hostile, so this never happens in the API. It happens in the **research worker** (`python -m app.research.worker`), which gets a stronger boundary than the static analyzers (spec section 36):

- **Its own container** (`research-worker` in Compose): no network at all, read-only root filesystem, no capabilities, `no-new-privileges`, non-root, memory, CPU and process limits. It does not mount the project data. The API copies each run's inputs into a shared spool directory, and that directory is the only thing the two containers share.
- **It checks itself.** At startup and every few seconds the worker checks from the inside that it has no network interface besides loopback and no route out, is not root, holds no capabilities, has `no_new_privs`, and cannot see writable project data. It reports this in a heartbeat. It refuses every task while a required check fails, and the API refuses to queue runs while the heartbeat is missing, stale or failing. No setting turns these checks off.
- **Inside the worker, each run gets more limits.** QEMU starts through `launcher.py`, which applies rlimits and installs a seccomp filter. The filter makes every `execve` from the emulated program fail, so `system("/bin/sh ...")` is recorded in the trace and refused rather than running the worker's own shell. Where the kernel supports Landlock, the launcher also limits file access to the run's workspace and read-only system directories. A time limit kills the program and anything it started. Each run gets a fresh workspace that is deleted afterwards.

What a run gives you:

| Feature | How |
| --- | --- |
| QEMU | User-mode emulation (`qemu-<target> -L <rootfs>`). The target comes from the ELF header: ARM, AArch64, MIPS (o32, n32, 64), x86, PowerPC, RISC-V, SuperH, SPARC and more. The firmware's extracted root filesystem (or root tarball) is copied into the workspace. Paths are normalised and link targets rewritten so nothing points outside it |
| Syscall tracing | QEMU's `-strace` log, parsed into events plus a summary: files opened (and missing), sockets and ports bound, programs it tried to start, devices, signals. These become findings (`dynamic:*`, source `emulation`): listening ports, shell commands, sensitive files, flash/NVRAM devices, crashes |
| GDB | QEMU's GDB stub on loopback and `gdb-multiarch` in batch mode. Breakpoints by address (as in the Code view; PIE binaries are rebased) or symbol name. At each stop it records registers, a backtrace and stack words |

In the UI, an ELF file's **Dynamic** tab runs it (arguments, environment, standard input, time limit, GDB breakpoints) and shows output, behaviour, GDB stops and a filterable syscall list. The project's **Research** tab shows the worker's isolation checks and tools, every run, and the behaviour findings.

Full-system emulation (booting the firmware's kernel), network simulation, interactive GDB, symbolic execution and vulnerability detection are not built yet; see Roadmap.md.

## Storage

- The uploaded firmware is written to `data/projects/<id>/firmware/original.bin` and made read-only. The system never modifies it.
- Extracted and carved artifacts are stored read-only in `data/projects/<id>/artifacts/<sha256 prefix>/<sha256>`. Identical content is stored once. Re-running discovery replaces them.
- Analysis results are stored once per cache key as gzip-compressed JSON in `data/cache/analysis/`, read-only. Result rows, findings, search entries, custom YARA rules, bookmarks and annotations are in PostgreSQL. Global search uses `pg_trgm` indexes; the migration creates the extension.
- Research run results are JSON files in `data/projects/<id>/research/<run>.json`; the run rows (with a summary, the worker's isolation report and tool versions) are in PostgreSQL.
- Metadata (projects, artifacts, relationships, extractions, signature hits, jobs) is stored in PostgreSQL. Large binaries stay on disk, as the spec requires.
- Jobs are not retried or cancelled yet. A job that was running during a restart is marked failed.
