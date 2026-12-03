# Firmware Playground Roadmap

This file tracks implementation against the phases in
[`docs/SOFTWARE_DESIGN_SPECIFICATION.md`](docs/SOFTWARE_DESIGN_SPECIFICATION.md)
(v1.1, section 60). Keep it current as work lands. Each item is one of:

- **Done**: implemented and covered by tests or a browser check.
- **Partial**: some of it works; the gap is noted.
- **Not started**: planned, no code yet.
- **Skipped**: deliberately not done for now. The reason is given.

Last updated: 2026-12-03 (Phase 1 merged in PR #2 to #4; Phase 2 firmware discovery merged; Phase 3 binary analysis merged; Phase 4 reverse engineering merged; Phase 5 intelligence merged; Phase 6 comparison in review; Phase 9 reports, export, SBOM and CVEs in review).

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
| Artifact storage | Done | Artifact metadata in PostgreSQL. Original image in `data/projects/<id>/firmware/original.bin`, read-only. Derived artifacts (Phase 2) are stored read-only by SHA-256 in `data/projects/<id>/artifacts/`. |
| SHA-256 hashing | Done | Computed in one streaming pass with MD5, SHA-1, entropy and MIME sniffing. Runs as the `hash-firmware` job. |
| Database | Done | PostgreSQL via SQLAlchemy 2 (async, asyncpg). Schema managed by Alembic; migrations run on startup. Migration tests check that the head matches the models. |
| Basic job system | Partial | Jobs persist in PostgreSQL. Two in-process asyncio workers, one handler per tool (`hash-firmware`, `discover-firmware`). Queued jobs are requeued after a restart, and running jobs are marked failed. Job parameters and live log lines are stored on the job. Not yet: retries, priorities, cancellation, job-level timeouts, dependencies. Extraction subprocesses do have resource limits (Phase 2). |
| README with run steps | Done | Root `README.md`: prerequisites, setup, run commands, configuration, tests, API overview. |
| Native Linux installer | Done | `scripts/install.sh`: system packages, Python, Node.js, PostgreSQL role and database, venv, frontend build, nginx site, systemd unit, health checks. Idempotent. Tested end to end (including a re-run and an upload through nginx) on Ubuntu 24.04, on a prepared host and in a clean container, both without systemd. Not yet run on dnf, pacman or zypper systems or under systemd, because those mirrors were not reachable from the test environment; see the note below. |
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
| Custom signature engine | Done | `backend/app/discovery/`. 37 built-in signatures in `signatures.yaml` cover every format in spec section 9: ELF, PE, Mach-O, U-Boot uImage, FIT and device trees, SquashFS (LE/BE), CramFS, JFFS2, ext2/3/4, UBI, CPIO (newc/odc), TAR, GZIP, XZ, LZMA, BZIP2, ZIP, 7-Zip, TRX, ARM zImage, plus Linux and U-Boot version strings. Every match is validated by a header parser (CRCs, length fields, a bounded decompression probe), and structures with a known size hide the matches inside them. Custom signatures load from `FP_SIGNATURES_DIR` (section 9 "externally configurable"); a bad file is logged and skipped. About 50 MB/s on random data. |
| Binwalk integration | Done | `backend/app/tools/binwalk.py`. Optional: detected on `PATH` with its version. Its scan results are normalized into the same signature hits (shown with source `binwalk`), and filesystems only Binwalk finds become structures. It extracts formats with no native extractor (JFFS2, CramFS, ext, UBI, 7-Zip, SquashFS with lzo/lz4/zstd or v3). Binwalk 2 (text table) and 3 (JSON log) are both parsed. Tested against real Binwalk 2.3.3 and a scripted Binwalk 3 stand-in. Not in the Docker image unless built with `FP_WITH_BINWALK=true`. Without it, everything else works and `/api/tools` says it is missing. |
| Firmware structure detection | Done | Hits become a layout of structures, padding (0x00/0xFF fill) and unknown data, stored on the firmware artifact and shown on the Structure tab. Summary of detected parts (for example "U-Boot uImage, SquashFS, Linux kernel") and a firmware architecture from ELF headers or the uImage header. |
| Recursive extraction | Done | Breadth-first, depth configurable per run (default 8, max 32; `FP_DISCOVERY_MAX_DEPTH`). No infinite recursion: depth limit, content that repeats an ancestor is never expanded, identical content is expanded once. Each extraction records parent artifact, source offset, source size, tool, tool version, status (complete, partial, failed, unsupported) and generated artifacts (section 11). Extractors run in child processes with rlimits and timeouts; paths from archives never decide where bytes are written. |
| Filesystem explorer | Done | Files tab: lazy-loading tree from the firmware through carved regions and filesystems to files, opened at the first filesystem. Details panel shows section 25 metadata, provenance, relationships and a 4 KiB preview (text for text types, hex for the rest). Section 12 also lists dedicated viewers (JSON, XML, HTML, images, SQLite, archives, ELF); those are not built yet, see below. |
| Artifact model | Done | Artifacts now carry section 13 file type, virtual path, storage path, original offset and size, extracted size, depth, the extraction that produced them, architecture, detection and details. One migration (`8618c599e36e`) adds the columns and tables and moves existing firmware rows to the new path fields. |
| Artifact relationships | Done | `artifact_relationships` table with `CONTAINS`, `EXTRACTED_FROM`, `DERIVED_FROM` (decompressed streams) and `REFERENCES` (symlinks and hardlinks resolved inside the same container). Listed per artifact and by `/api/projects/{id}/relationships`. The graph view itself is Phase 5. |

Phase 2 checks:

- Backend: 78 pytest tests (60 new). Signature engine (spec formats, CRC rejection, nested matches, random data, hostile headers, custom signatures), path cleaning, recursive extraction (the full router image, provenance, content-addressed read-only storage, path traversal, symlinks, depth limit, duplicates and ancestor loops, decompression bomb, byte and artifact budgets, corrupt SquashFS, memory limit and timeout in the sandbox), Binwalk (missing, scripted v3, real 2.3.3, v2 parsing), the API (automatic discovery, tree, content headers and limits, provenance, relationships, re-run, validation, tools) and the data migration.
- Frontend: 26 Vitest tests (10 new), including a check that a hostile HTML file previews as text and never renders.
- End-to-end browser run against the real API with Binwalk 2.3.3 installed: upload a synthetic router image (uImage kernel plus SquashFS root), watch discovery finish, browse to `/bin/busybox` and see its MIPS architecture and provenance. No console errors. No horizontal scroll at phone width.
- The pinned `requirements.txt` installs into a clean venv and runs discovery from a copy of the files the Dockerfile copies.

Open for Phase 2 (needs Ian locally):

- `docker compose up --build`, then upload a real vendor image and check the Files tab. Not run here (no Docker daemon). Try once with `FP_WITH_BINWALK=true` too; the Debian Binwalk package in the image was not built here.
- Real-world firmware. Tests use synthetic images built in `backend/tests/firmware_builder.py` and two small fixtures (`rootfs.squashfs`, `small.jffs2`, made by `backend/tests/make_fixtures.py`). No vendor images were tried.
- Binwalk 3 was only tested with a scripted stand-in that mimics its JSON log and output layout.

Not done in Phase 2, and why:

- **Dedicated file viewers** (JSON, XML, HTML, images, SQLite, archive listings): Partial. Phase 3 added JSON, image and SQLite viewers and the full hex viewer. XML, HTML and archive listings still show as text or hex.
- **Native CramFS, JFFS2, ext, UBI and 7-Zip extraction**: Skipped for now. Detected natively, extracted through Binwalk when installed. Writing safe parsers for each is a large job; Binwalk already wraps proven tools.
- **FIT image contents**: Skipped. FIT images and device trees are detected and scanned for embedded payloads, but their nodes are not parsed into artifacts yet.
- **Tool containers and network isolation** (spec sections 35 and 36): Partial. Extractors run in separate processes with kernel resource limits and a scrubbed environment, and the API container runs as non-root with no capabilities and `no-new-privileges`. Per-tool containers and blocking network access for tools are not done; they need a container runtime the API can drive.
- **Discovery cancellation**: Not started, with the rest of the job system's cancellation work.

## Phase 3: Binary Analysis

| Item | Status | Notes |
| --- | --- | --- |
| LIEF | Done | `lief==1.0.0`, registered as a tool with its version. Primary ELF parser and PE header reader. Runs only inside the analysis sandbox. |
| pyelftools | Done | `pyelftools==0.33`. Cross-checks LIEF, reads the symbol table and debug info, maps strings to ELF sections, and is the fallback when LIEF refuses a file. |
| Architecture detection | Done | `backend/app/analysis/architecture.py`. Headers first (ELF, PE, Mach-O, uImage), then instruction-idiom scoring for raw code: MIPS BE/LE, ARM LE/BE, Thumb, AArch64, PowerPC, x86, x86-64, RISC-V, SuperH. Reports a confidence and the candidates, and refuses to guess on compressed or encrypted data (entropy above 7.5). ELF results always set the artifact's architecture; heuristics only fill an empty value at medium or high confidence. |
| ELF analyzer | Done | Section 14: header, ABI (EABI version and float ABI, MIPS o32/n32/n64 and ISA, RISC-V, PPC64), interpreter, SONAME, RPATH/RUNPATH, needed libraries, sections, segments, symbols, imports and exports, relocations, dynamic entries, hardening (NX, PIE, RELRO, stack canary, FORTIFY) and stripped/debug-info state. Large tables are capped. Binaries tab lists every ELF in the project. |
| Strings analyzer | Done | Section 19: ASCII, UTF-8, UTF-16LE and UTF-16BE, configurable minimum length. Classifies URLs, IPv4/IPv6, emails, paths, shell commands, credentials, private keys and certificates, hashes, versions and more; findings carry a severity. Strings are tagged with their ELF section. Filtered and paged by the server. Runs automatically on the firmware image and on demand on any file. |
| Hex viewer | Done | Section 17: virtualized over files of any size (64 KiB pages, LRU cache), go to offset, hex/text/regex search on the server, selection with a data inspector (integers in both byte orders, floats, strings), bookmarks and annotations stored per artifact, a boundaries list (layout, child artifacts, ELF sections) and an entropy strip. Read-only. |
| Entropy analyzer | Done | Section 18: windowed Shannon entropy (window configurable, default 4 KiB), downsampled for the chart, with regions classified as empty, low, code, high or random. Clicking the chart or a region opens the hex viewer at that offset. |
| Binary metadata | Done | Format identification, magic bytes, architecture with confidence, byte statistics, image dimensions, SQLite header, PE machine, subsystem, entry point and imports. |
| Dedicated viewers (from Phase 2) | Partial | JSON tree, image (MIME taken from the bytes, shown only through `<img>`) and SQLite (private read-only copy, `trusted_schema` off, views and triggers listed but never run, first 200 rows). XML, HTML and archive listings are not built. |
| Analyzer capabilities, caching, reproducibility | Done | Sections 50, 51, 53 to 55. Each analyzer declares what it supports and produces, its tools, its config and when it runs automatically. Results are cached by content hash, analyzer version, tool versions and config hash; each result row records those plus timings, so a result is marked stale when an analyzer or tool version changes. Analysis runs automatically after discovery, and any analyzer can be run by hand per file. |

Phase 3 checks:

- Backend: 129 pytest tests pass, 1 skipped (51 new). Entropy, strings (encodings, overlap, classification, ELF sections), architecture (headers, heuristics, random data), ELF (cross-compiled ARM PIE and MIPS shared-library fixtures, junk input), metadata, SQLite (hostile schema), the sandbox (timeout, memory limit), capabilities, the cache and search, plus API tests over a synthetic firmware with ELF, SQLite, JSON, PNG and passwd files.
- Frontend: 43 Vitest tests (17 new), typecheck and build.
- End-to-end browser run against the real API: upload, automatic analysis, entropy chart click to hex, data inspector, strings findings, Binaries tab to Files, ELF view, SQLite, JSON and image viewers. No horizontal scroll at phone width.

Open for Phase 3 (needs Ian locally):

- `docker compose up --build`: check that the LIEF wheel installs in `python:3.13-slim` and that the analysis worker's 2 GB address-space limit leaves room for LIEF on big binaries. Not run here (no Docker daemon).
- A real vendor firmware, to see how long automatic analysis takes and whether the architecture heuristic agrees with the ELF headers.

Not done in Phase 3, and why:

- **Hex patching**: Not started. The viewer is read-only. The spec says a patch makes a new derived artifact; that needs the derived-artifact write path and fits with Phase 5 or later.
- **Strings on every extracted file automatically**: Skipped on purpose. It runs on the firmware image automatically and on any file on demand. Running it on thousands of files would cost far more storage than it is worth.
- **Annotations on extracted files survive re-discovery**: Not done. Re-running discovery creates new artifact IDs, so annotations on extracted files are lost (annotations on the firmware image are kept).
- **Heuristic architecture detection**: Partial. Limited to the ISAs listed above. Others are only found from headers.
- **Structure tab to hex link**: Not done. Layout entries are in the hex viewer's boundaries list instead.
- **Per-tool containers and network isolation**: Still partial, as in Phase 2. Analyzers run in a sandboxed child process with rlimits and a timeout.

## Phase 4: Reverse Engineering

| Item | Status | Notes |
| --- | --- | --- |
| Capstone | Done | `capstone==5.0.9`, registered as a tool with its version. `backend/app/analysis/code.py`: recursive-descent disassembly from the entry point, symbols, init/fini arrays and code pointers found in data. Tracks constants per basic block to resolve ARM literal pools and `add pc`, Thumb pointers, MIPS `$gp`/GOT calls (local and global GOT), AArch64 `adrp` pairs, x86-64 RIP-relative loads and PLT/GOT slots, so imports show as `name@plt`. Finds `main` through `__libc_start_main`. ELF with or without a section table, and raw images with a chosen architecture and base address. Runs in the analysis sandbox, automatically on ELF files. |
| Disassembly viewer | Done | Code tab (section 15). Function listing or a linear window around any address, labels, block starts, clickable call and jump targets, data references with their strings, an "N references" link on each address, back and forward history, go to address, and file offsets that open the hex viewer. Windows outside known functions are decoded on demand by a hidden sandboxed analyzer and cached. |
| Ghidra integration | Partial | Section 16. `analyzeHeadless` runs in a dedicated `analyze-ghidra` job lane (1 worker by default, so it never blocks other jobs) with rlimits, a heap limit, a wall-clock timeout that kills the process group, a scrubbed environment and a throwaway project. A Java post-script (`backend/app/tools/ghidra_scripts/FirmwarePlaygroundExport.java`) exports functions, blocks, symbols, strings, xrefs and decompiled C to JSON, which Python normalizes into the same shape as Capstone's. Detected from settings, `GHIDRA_INSTALL_DIR`, `PATH` or `/opt/ghidra` with its Java version (section 34); when missing, the tools list and the Code tab say why and everything else works. Optional in the API image (`FP_WITH_GHIDRA`). Partial because it has not run against a real Ghidra here (see below). |
| Decompiled code viewer | Done | Ghidra's C with syntax highlighting; names of functions and labels are links that open that function's decompiled code. Shows Ghidra's error for functions it could not decompile. Explains how to install Ghidra when it is missing. |
| Function browser | Done | Server-side search, kind filter (functions, imports, thunks) and sort, with size, blocks, calls and callers. Function detail endpoint lists blocks, callers, callees, strings and data. |
| Symbol browser | Done | Symbols, imports and labels with search and kind filter; each opens the disassembly. |
| Cross references | Done | References to and from any address (calls, jumps, data), with the containing function, each a link. Available from both providers. |

Phase 4 checks:

- Backend: 152 pytest tests pass, 1 skipped (23 new in `tests/test_code.py`). Capstone on the ARM/Thumb PIE, MIPS shared library, new x86-64 PIE and stripped static AArch64 fixtures; raw images; refusal on random data; hostile ELFs (bad headers, huge counts, missing sections); the on-demand window; Ghidra detection, command limits, export normalization (PIE rebase, junk input) and failure handling; the Ghidra lane with a stand-in `analyzeHeadless` that takes 3 seconds while another analysis job finishes; the code API with and without results.
- Frontend: 48 Vitest tests (5 new), typecheck and build.
- End-to-end browser run against the real API with a stand-in Ghidra: disassembly, following a call and back, running Ghidra, decompiled view and its links, cross references, symbols. No horizontal scroll at phone width.

Open for Phase 4 (needs Ian locally):

- **Real Ghidra.** Ghidra could not be downloaded in this environment, so the export script was compile-checked against stub classes and the pipeline was tested with a stand-in. Run it once with Ghidra 11.x or 12.x and JDK 21 (`FP_GHIDRA_INSTALL_DIR=/path/to/ghidra`, then Run Ghidra on an ELF in the Code tab) and check that functions and decompiled code appear.
- `FP_WITH_GHIDRA=true FP_GHIDRA_URL=... FP_GHIDRA_SHA256=... docker compose up --build`: check that the JDK installs, Ghidra is found at `/opt/ghidra`, and the 2 GB heap is enough with `cap_drop: ALL`.
- `docker compose up --build` without Ghidra: check that the Capstone wheel installs in `python:3.13-slim`.

Not done in Phase 4, and why:

- **Ghidra in its own container.** Partial. Section 16 asks for a dedicated worker; it is a dedicated job lane and process with limits inside the API container, like the other analyzers. A separate container needs a queue between containers, which is not in place yet (see the Redis decision below).
- **Control-flow graph view.** Not started. Blocks and edges are in the API (`/code/function`), but there is no graph drawing yet. It needs a layout library and fits with the Phase 6 function diff.
- **Decompiling one function on demand.** Not done. Ghidra decompiles up to `decompile_limit` functions (default 2000) per run; a later function needs a re-run with a higher limit. On-demand decompile needs a long-lived Ghidra process.
- **Gaps between functions.** Code reached only through computed jumps that the constant tracker cannot resolve is not found by Capstone. It can still be viewed with go to address, and Ghidra finds more.
- **Raw firmware images.** Basic. The user picks the architecture and base address; there is no automatic base-address detection or memory map for multi-region images.
- **Renaming, comments and types in the code view.** Not started; the spec does not require them for Phase 4.

## Phase 5: Intelligence

| Item | Status | Notes |
| --- | --- | --- |
| YARA | Done | Section 22. `yara-python==4.5.4` as an analysis provider in the sandbox. 14 built-in firmware rules (`backend/app/analysis/yara_rules/firmware.yar`) plus custom rules imported through the YARA tab or `POST /api/yara/rules`, each checked by compiling it, with `include` refused. Runs automatically on the firmware image and on executables, scripts, configuration, keys, certificates and other binaries; on demand on any artifact, or recursively on a filesystem or the whole firmware. The active rule set is stored by its SHA-256, which is part of the cache key. Matches show offsets (opening the hex viewer) and matched strings, export as JSON, and become findings. Without YARA the analyzer reports itself unavailable, the UI says so, and the rest of the app works. |
| Findings | Done | Section 42. A `findings` table rebuilt from each saved result (strings, YARA, configuration, web and ELF analyzers), with INFORMATION, NOTICE, WARNING and CRITICAL severities. Every finding references its artifact and carries a location (offset, line, address or endpoint) that opens the matching viewer. Project Findings tab with severity and source filters, search and paging; a Findings tab on each artifact. |
| Configuration analyzer | Done | Section 20. `backend/app/analysis/configfiles.py` parses passwd, shadow, group, hosts, resolv.conf, inittab, init scripts, OpenWrt UCI, Broadcom NVRAM, U-Boot environments, BusyBox config and sshd_config, chosen by path or content. Inside raw images it finds NVRAM blocks and CRC-checked U-Boot environments. Findings include empty or weak passwords, extra UID 0 accounts, telnet without login, bind shells, serial shells, secrets in UCI and `init=/bin/sh` in bootargs. Config tab with the parsed records and line jumps. |
| Web application analyzer | Done | Section 21. Finds web roots (`/www`, `/htdocs`, `/web`, `/var/www` and similar) and the server for each filesystem. Counts pages, JavaScript, CSS, images, templates and CGI binaries, reads lighttpd, uhttpd, Boa, nginx, GoAhead and Apache-style configs, and collects endpoints from forms, links, JavaScript calls, CGI files and strings in the server binary. Sensitive endpoints become findings. Web app tab on directories and filesystems. |
| Artifact graph | Done | Section 24. `GET /api/projects/{id}/graph` returns an overview (containers, web roots, executables, libraries and files with findings, with folders collapsed) or one artifact with its container chain, children, relationships, YARA rules and its most connected functions with their calls. SVG view with zoom, pan, fit, relationship filters, search (local, then server), node selection, a relationship inspector, keyboard access, and navigation to artifacts, functions (code view) and rules. Libraries are now linked to the executables that need them (`DEPENDS_ON`). |
| Global search | Done | Section 45. A `search_entries` table with `pg_trgm` indexes, rebuilt with each result: strings, URLs, IPs, symbols, functions, decompiled code, config values and web endpoints, plus artifact names, paths, findings and YARA rules queried directly. Results are grouped by kind and each opens the artifact in the right viewer at the right place. |

Phase 5 checks:

- Backend: 170 pytest tests pass, 1 skipped (18 new in `tests/test_intelligence.py`). Config parsers on good and hostile input (binary junk, huge lines, bad CRCs), the web analyzer, YARA rules and the `include` refusal, finding derivation, and API tests on a built test image with a U-Boot environment, a root filesystem and a web root: the automatic plan, findings and their filters, re-runs replacing old findings, manual web analysis, custom YARA rules and scans, search, the graph, and the whole flow with YARA turned off.
- Frontend: 56 Vitest tests (8 new), typecheck and build.
- End-to-end browser run against the real API: findings opening the config viewer at the right line, search hits opening the web app tab, graph overview and focus, Config & web, and YARA import and scan. No horizontal scroll at phone width.

Open for Phase 5 (needs Ian locally):

- `docker compose up --build`: check that the `yara-python` wheel installs in `python:3.13-slim`, and that the database user may run `CREATE EXTENSION pg_trgm` (the Compose user is the owner, so it should).
- A real vendor image: the test image is synthetic, so look at how many findings, endpoints and graph nodes a real router image gives, and whether any rule is too noisy.
- Search speed on a large image (100k+ strings): the indexes are in place but have only been tried on small data.

Not done in Phase 5, and why:

- **Triage of findings** (false positive, accepted, notes). Not started. Section 42 asks only for severities and the artifact link; triage fits with reporting (section 43).
- **YARA rule editor and versioning.** Basic. Rules are imported as text, enabled or disabled, edited or deleted through the API; there is no in-app editor with highlighting or history.
- **Function nodes in the overview graph.** Functions appear when an executable is focused, limited to the 40 most connected, so large binaries stay readable. Full call graphs belong with the control-flow graph view (Phase 4 note).
- **Web endpoints from compiled handlers.** Endpoints in server binaries are found from strings, not from the handler table, so some routes may be missed or unlabelled.

## Phase 6: Comparison

| Item | Status | Notes |
| --- | --- | --- |
| Firmware diff | Done | Section 23. A comparison picks a base (older) and target (newer) project and runs a `compare-firmware` job. Results are stored by `sha256(engine version, inputs digest)`; the digest covers both artifact trees, every analysis cache key used and the config, so a re-run with nothing changed reuses the stored result and a forced run recomputes it. A comparison is marked out of date when either project finishes a new hash, discovery or analysis job. Compare page (`#/compare`) with a list and create form, a "Compare with another version" card on each project, and a comparison view with Overview (metrics, image hashes, layout changes, reproducibility), Files, Functions, Binary, Strings, Config & executables and Findings tabs. |
| Binary diff | Done | `backend/app/compare/binary.py`, run as the hidden `binary-diff` analyzer in the sandbox and cached. Content-defined chunking (vectorized rolling hash), runs of identical chunks collapsed, then aligned; changed regions are trimmed to the byte. Reports equal, inserted, deleted and replaced bytes, a similarity score and up to 20,000 regions, plus a unified text diff for small text files. Runs on the two images and on each modified file on demand. UI: a region map of both files, a regions table and a side-by-side hex view of each region. About 5.5 s for 64 MB. |
| Function diff | Done | `backend/app/compare/functions.py`. Works from the Capstone results (run automatically for a side that lacks them) and uses Ghidra only when both sides have it. Each function gets an exact byte hash, a hash with addresses masked (image addresses, PC- and GP-relative operands), a MinHash of mnemonic 3-grams, callees and strings. Matching goes by name, then unique hash, then fuzzy similarity, then call-graph propagation, so stripped binaries match too. Status per function: modified, added, removed or unchanged (with a moved flag). UI: per-binary function table and a side-by-side instruction diff that ignores moved addresses. Runs automatically for up to `FP_COMPARE_MAX_BINARIES` modified ELF files; others on demand. |
| Filesystem diff | Done | `backend/app/compare/filesystem.py`. Containers are matched by name (without the image name and offset), then by kind and type; files by path, with moves found by a unique SHA-256. Status: added, removed, modified, moved, metadata (mode or link target only) or unchanged, with `+ − ~` markers, filters, search and paging. Each modified file opens a text diff, binary diff or function diff. |
| Analysis comparison | Done | `backend/app/compare/analysis.py`. Image and file hashes, layout, strings (added and removed, capped at 5,000 each), configuration values per file (DiffViewer), ELF security flags (with weakened protections called out), imports, exports and libraries, web endpoints, and findings (new, resolved, persisting, by severity). |

Phase 6 checks:

- Backend: all pytest tests pass (14 new in `tests/test_compare.py`): binary diff on inserts, deletes, replacements and identical files, hostile input (empty, huge, random), function diff on plain and stripped builds of a test `httpd` v1 and v2 (`tests/fixtures/elf/httpd2.c`), filesystem diff with moves and metadata changes, and API tests on two built images: the comparison, result reuse, forced re-runs, staleness, file pairs, findings and strings.
- Frontend: 64 Vitest tests (8 new), typecheck and build.
- End-to-end browser run against the real API on two built images: overview, files with a text diff, functions with the side-by-side code diff, binary region map and hex, config DiffViewer and findings. No console errors and no horizontal scroll at phone width.
- Fixes to the Phase 4 Capstone disassembler found while testing the function diff (disassembly analyzer version 1.0.1, so old results are recomputed): a block stops at another function's entry, a jump into a named symbol or another section counts as a tail call, and `main` is found in stripped binaries through `__libc_start_main`.

Open for Phase 6 (needs Ian locally):

- `docker compose up --build` and `alembic upgrade head` (new migration `c6f2a9d41e07`, creating the `comparisons` table). The Phase 7 branch adds a migration on the same parent, so whichever merges second must re-point its `down_revision`.
- Two real versions of a vendor image: check the file and function counts make sense and how long the comparison takes on a large image.
- A function diff with Ghidra on both sides.

Not done in Phase 6, and why:

- **Control-flow graph diff.** Not started. The function diff compares instruction listings; a graph diff needs the graph view, which is still open from Phase 4.
- **Function diff of raw images.** Only ELF files are diffed by function. Raw images need a known architecture and base address on both sides, which Phase 4 leaves to the user.
- **Strings per file.** Strings are compared for the firmware image as a whole; changed strings inside each file are reached through the file's text or binary diff.
- **Deep links from a region into the hex viewer.** The comparison shows its own side-by-side hex view; it does not open the artifact's hex viewer at the offset.
- **Automatic function diff limit.** Only the first `FP_COMPARE_MAX_BINARIES` (default 50) modified ELF files are diffed by function automatically, to keep big comparisons bounded; the rest run when opened.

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

## Phase 9: Reports, export, SBOM and CVEs

The spec defines Phases 1 to 8. Ian chose Phase 9 to cover spec sections 43 (reports) and 44 (export), plus two section 46 future features: SBOM generation and offline CVE matching.

| Item | Status | Notes |
| --- | --- | --- |
| Component identification | Done | `backend/app/sbom/identify.py`, run as the `component-scan` analyzer in the sandbox and cached. Bounded byte patterns for version strings (BusyBox, OpenSSL, Dropbear, the Linux kernel, U-Boot, uClibc, glibc, dnsmasq, lighttpd, curl and others), file names that carry the real release (libc and zlib sonames), opkg and dpkg status files (only installed packages) and `os-release` / `openwrt_release`. A `build-inventory` job runs it after the analysis plan, merges results by product and version and records each piece of evidence with its path and offset. |
| CPE and purl | Done | `backend/app/sbom/versions.py`. CPE 2.3 names with escaping, `pkg:generic` purls, and a tolerant version comparator for ranges. |
| Offline vulnerability feeds | Done | NVD JSON 1.1 and 2.0, plain or gzip, uploaded as a raw body. Parsed as a stream in the sandbox with size, time and result limits; entries without CPE configurations are counted and skipped. Each feed records its SHA-256 and counts; a CVE already stored from an earlier feed is replaced by the newer entry. |
| CVE matching | Partial | CPE vendor, product and version ranges (start and end, inclusive or exclusive, or an exact version) against each component. Every match is a `vulnerability-matcher` finding (CRITICAL and HIGH as critical, MEDIUM as warning, LOW as notice). All projects are matched again after a feed is imported or removed. Configurations that need two CPEs together (AND nodes) are matched on the vulnerable CPE alone, so a few matches may be wider than NVD's. |
| SBOM | Done | CycloneDX 1.6 (with matched vulnerabilities, evidence and hashes) and SPDX 2.3, both JSON. Document ids are a UUID5 of the inventory digest, so output is reproducible. |
| Reports | Done | `backend/app/reports/`. One outline, rendered as JSON, Markdown, HTML (self-contained, CSP, no scripts, light and dark) and PDF (fpdf2; DejaVu Sans when installed, else Latin-1 with replacements). Sections: firmware metadata and hashes, structures, filesystems, files, executables, architectures, dependencies, strings, findings, YARA, entropy, components, vulnerabilities, jobs and tool versions. Any subset can be picked. Long lists are capped and the report says so. |
| Exports | Done | Any artifact's bytes, its analysis JSON, its disassembly and Ghidra's decompiled C, directly. Folders, filesystems, all executables and libraries, and the whole project as `export-archive` jobs writing `tar.gz` with a manifest and `SHA256SUMS`. Paths are sanitised; symlinks are stored as links. Archives over `FP_EXPORT_MAX_BYTES` fail cleanly, and only the newest `FP_EXPORT_KEEP` per project are kept. |
| UI | Done | "Components & CVEs" tab (inventory, matches by severity, component table, component panel whose evidence opens the hex view, feed import), "Reports & export" tab, and an Export card on every artifact. A vulnerability finding opens its component. |

Phase 9 checks:

- Backend: all pytest tests pass (212, 28 new in `tests/test_phase9.py`): version and range logic, CPE escaping, identification on a built image with an opkg database, hostile inputs (huge lines, binary noise, malformed feeds), NVD 1.1 and 2.0 parsing, matching and findings, both SBOMs, every report format, archive layout and path sanitising, and the API end to end.
- Frontend: 69 Vitest tests (5 new), typecheck and build.
- Browser run against the real API: components, matches, evidence into the hex view, a finding opening its component, a project archive export, the PDF and the HTML report in light and dark. No horizontal scroll at phone width; no new console errors.

Open for Phase 9 (needs Ian locally):

- `docker compose up --build`: the image now installs `fonts-dejavu-core` and the new pins `fpdf2`, `pillow` and `fonttools`. Check the PDF report prints non-Latin text.
- `alembic upgrade head` (new migration `40f7eeb1aea8` on `c6f2a9d41e07`). Phase 7 also adds a migration on that parent, so whichever merges second must re-point its `down_revision`.
- Import a real NVD feed (for example a yearly `nvdcve-2.0-2024.json.gz`) and check the import time and memory, then the matches on a real vendor image.
- A real firmware image: check the component list for false positives and misses.
- The Linux installer (`scripts/install.sh`) does not install DejaVu fonts; the PDF still works with the fallback font.

Not done in Phase 9, and why:

- **OSV and other feed formats.** Only NVD JSON. OSV is keyed by ecosystem packages, which embedded firmware rarely maps to; it can be added as another reader.
- **Components without a CPE.** Packages the registry cannot map to a vendor and product are listed and go in the SBOMs but are not matched, since guessing a CPE gives false matches.
- **AND configurations.** See CVE matching above.
- **Online feed download.** Skipped on purpose: the app stays offline, and feeds are imported by the user.
- **Importing a project archive.** Exports only; restoring a project from its archive is not built.
- **Files in the SBOM.** The SBOMs list components with their evidence paths, not every file in the image.
- **Components in global search.** Components and CVEs are not yet search entries.

---

## Skipped and changed decisions

- **Rust backend removed.** The first Phase 1 draft used Rust (axum). Spec v1.1 moved the backend to Python and FastAPI and makes Rust an optional later step in Phase 8. The Rust crates were deleted from this branch.
- **Signature scanner moved to Phase 2.** Spec v1.1 Phase 1 does not include it. The Rust version was removed with the Rust backend; Phase 2 rebuilt it in Python.
- **Rescan endpoint.** Removed in Phase 1 with the old scanner. Phase 2 brings it back as `POST /api/projects/{id}/discovery`.
- **`artifacts.path` changed meaning in Phase 2.** It is now the virtual path (`/router.bin`, `/usr/sbin/httpd`), as spec section 25 describes. The on-disk location moved to `storage_path`; the migration converts existing rows.
- **SquashFS through PySquashfsImage (LGPL, pure Python).** Chosen over calling `unsquashfs` so the common case needs no external tool. It runs in the sandboxed extractor process like every other extractor.
- **Redis or another external queue not used.** Spec 32 allows the implementation to be chosen during development. The in-process queue keeps Phase 1 small. Revisit when workers run in separate processes.
- **Installer: no bundled Python.** On distributions without Python 3.12 (Debian 12, RHEL 8) the installer stops with a clear message instead of downloading a standalone Python build. Doing that would mean fetching and running a third-party binary; Docker is the supported route there. The dnf, pacman and zypper paths and the systemd unit follow those distributions' documented layouts but have not been run yet.
- **QEMU and other external tools.** Not installed or wired up yet. Their phases come later, so nothing has been skipped there. YARA (`yara-python`) is in the API image since Phase 5 and stays optional at runtime. Binwalk is an optional provider since Phase 2, and Ghidra an optional analyzer since Phase 4; both are left out of the API image unless asked for at build time.
