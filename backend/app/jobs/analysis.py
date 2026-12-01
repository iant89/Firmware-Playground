"""Phase 3 analysis jobs.

`analyze-firmware` is the automatic plan (spec section 54), queued after
discovery: binary metadata, entropy and strings on the firmware image, and the
ELF analyzer (plus binary metadata for other executables) on every extracted
binary. `analyze-artifact` runs the analyzers a user picks on one artifact
(section 55).

Both go through `execute()`, which applies the cache (section 51): an analyzer
runs at most once per content hash, analyzer version, tool versions and
configuration. Identical files in one run are analyzed once, and results from
earlier runs or other projects are reused. Every result row records what
section 50 asks for: tool, versions, configuration, input hash, times, exit
code and output hash.
"""

from __future__ import annotations

import asyncio
import json
import shutil
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sqlalchemy import delete, func, insert, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.analysis import derive, registry, yara_store
from app.analysis.cache import AnalysisCache
from app.analysis.code import ARCHES, DETECTED
from app.analysis.configfiles import format_for_path
from app.analysis.sandbox import AnalysisLimits, Task, TaskOutcome, run_tasks
from app.config import Settings
from app.db.models import AnalysisResultRow, ArtifactRow, FindingRow, JobRow, SearchEntryRow, YaraRuleRow
from app.ids import new_id, now_ms
from app.jobs.discovery import clean
from app.jobs.runner import (
    ANALYZE_ARTIFACT_TOOL,
    ANALYZE_FIRMWARE_TOOL,
    DISCOVERY_TOOL,
    GHIDRA_TOOL,
    YARA_TOOL,
    JobContext,
    JobFailed,
    JobRunner,
)
from app.tools import ghidra as ghidra_tool
from app.jobs.intelligence import Tree, WebApp, config_targets, find_webapps, link_dependencies, webapp_for
from app.tools.ghidra import Ghidra, GhidraError, GhidraLimits

ARCH_SOURCES = ("elf-analyzer", "binary-metadata")


@dataclass
class WorkItem:
    artifact_id: str
    sha256: str
    storage_path: str
    analyzer: registry.Analyzer
    config: dict[str, Any]
    file_type: str | None = None
    architecture: str | None = None
    # Manifest analyzers (web application) read a file the service writes instead of the artifact's bytes.
    input_path: Path | None = None
    resources: dict[str, Any] = field(default_factory=dict)

    @property
    def key(self) -> str:
        return registry.cache_key(self.sha256, self.analyzer, self.config)


class AnalysisService:
    def __init__(self, settings: Settings, runner: JobRunner) -> None:
        self.settings = settings
        self.runner = runner
        self.cache = AnalysisCache(settings.data_dir)
        # Tool discovery for Ghidra (spec section 34). Missing Ghidra only makes the Ghidra analyzer unavailable.
        if settings.ghidra_enabled:
            self.ghidra = Ghidra.detect(settings.ghidra_install_dir, settings.ghidra_java_home)
        else:
            self.ghidra = Ghidra(None, None, None, None, problem="Disabled by FP_GHIDRA_ENABLED=false.")
        registry.set_external("ghidra", self.ghidra.label)
        runner.add_lane("ghidra", [GHIDRA_TOOL], settings.ghidra_workers)
        runner.handlers[ANALYZE_FIRMWARE_TOOL] = self.run_plan
        runner.handlers[ANALYZE_ARTIFACT_TOOL] = self.run_manual
        runner.handlers[GHIDRA_TOOL] = self.run_manual
        runner.handlers[YARA_TOOL] = self.run_yara
        if settings.auto_analysis:
            runner.after_complete.setdefault(DISCOVERY_TOOL, []).append(self.queue_after_discovery)

    @property
    def ghidra_limits(self) -> GhidraLimits:
        s = self.settings
        return GhidraLimits(
            timeout_s=s.ghidra_timeout_s,
            analysis_timeout_s=s.ghidra_analysis_timeout_s,
            max_memory=s.ghidra_max_memory,
            cpus=s.ghidra_cpus,
            max_output_bytes=s.ghidra_max_output_bytes,
            cpu_seconds=max(s.ghidra_timeout_s * max(s.ghidra_cpus, 1), 60),
        )

    @property
    def limits(self) -> AnalysisLimits:
        s = self.settings
        return AnalysisLimits(
            memory_bytes=s.analysis_memory_bytes,
            cpu_seconds_per_task=s.analysis_cpu_s,
            task_wall_seconds=s.analysis_task_timeout_s,
            max_result_bytes=s.analysis_max_result_bytes,
            max_output_file_bytes=s.analysis_max_result_bytes + (8 << 20),
        )

    async def queue_after_discovery(self, project_id: str, artifact_id: str) -> None:
        async with self.runner.sessions() as session:
            if await active_analysis(session, project_id, ANALYZE_FIRMWARE_TOOL):
                return
        await self.runner.enqueue(project_id, artifact_id, ANALYZE_FIRMWARE_TOOL, {"trigger": "discovery"})

    # --- Handlers -------------------------------------------------------------------

    async def run_plan(self, context: JobContext, root: ArtifactRow) -> str:
        """The automatic plan over the firmware image and everything discovery extracted."""
        limit = self.settings.analysis_auto_max_artifacts
        async with self.runner.sessions() as session:
            rows = (
                await session.scalars(
                    select(ArtifactRow)
                    .where(ArtifactRow.project_id == context.project_id, ArtifactRow.storage_path.is_not(None), ArtifactRow.sha256.is_not(None))
                    .order_by(ArtifactRow.depth, ArtifactRow.created_at, ArtifactRow.id)
                )
            ).all()
            tree = await Tree.load(session, context.project_id)
        items: list[WorkItem] = []
        skipped = 0
        for row in rows:
            is_root = row.id == root.id
            for analyzer in registry.automatic(row.file_type, True, is_root=is_root):
                if not analyzer.available():
                    continue
                if not is_root and len(items) >= limit:
                    skipped += 1
                    continue
                items.append(WorkItem(row.id, row.sha256 or "", row.storage_path or "", analyzer, analyzer.clean_config(None), row.file_type, row.architecture))
        # Configuration analyzer (spec section 20): known files by path, and a scan of the image for U-Boot and NVRAM blocks.
        config_analyzer = registry.ANALYZERS["config-analyzer"]
        if root.storage_path and root.sha256:
            items.append(WorkItem(root.id, root.sha256, root.storage_path, config_analyzer, {"format": "scan"}, root.file_type, root.architecture))
        for node, fmt in config_targets(tree):
            if len(items) >= limit + 1:
                skipped += 1
                continue
            items.append(WorkItem(node.id, node.sha256 or "", node.storage_path or "", config_analyzer, {"format": fmt}, node.file_type))
        items = await self._prepare(items)
        context.log(f"Analysis plan: {len(items)} analyzer runs over {len({i.artifact_id for i in items})} artifacts")
        if skipped:
            context.log(f"Plan capped at {limit} runs; {skipped} more were skipped (FP_ANALYSIS_AUTO_MAX_ARTIFACTS)")
        if not registry.ANALYZERS["yara"].available():
            context.log("YARA is not installed; YARA rules were not run (pip install yara-python)")
        stats = await self.execute(context, items)
        # Web applications (spec section 21): one analysis per filesystem with a web root or a web server.
        webapps = find_webapps(tree)
        if webapps:
            context.log(f"Web applications: {', '.join(a.anchor.path for a in webapps[:5])}")
            web_stats = await self.execute_webapps(context, webapps)
            for key in ("complete", "cached", "ran", "failed"):
                stats[key] += web_stats[key]
        queued = await self._queue_ghidra(context, rows)
        extra = f" {skipped} skipped by the plan limit." if skipped else ""
        if queued:
            extra += f" Ghidra queued for {queued} executables."
        return (
            f"{stats['complete']} analyses complete ({stats['cached']} from cache, {stats['ran']} run), "
            f"{stats['failed']} failed.{extra}"
        )

    async def _queue_ghidra(self, context: JobContext, rows: list[ArtifactRow]) -> int:
        """FP_GHIDRA_AUTO: queue Ghidra for ELF executables after the automatic plan, one job per distinct file."""
        analyzer = registry.ANALYZERS["ghidra"]
        if not self.settings.ghidra_auto or not analyzer.available():
            return 0
        config = analyzer.clean_config(None)
        seen: set[str] = set()
        queued = 0
        for row in rows:
            if queued >= self.settings.ghidra_auto_max:
                break
            if row.file_type != "ELF" or not row.sha256 or row.sha256 in seen:
                continue
            seen.add(row.sha256)
            if self.cache.has(registry.cache_key(row.sha256, analyzer, config)):
                continue
            await self.runner.enqueue(context.project_id, row.id, GHIDRA_TOOL, {"analyzers": ["ghidra"], "config": {}, "force": False, "trigger": "automatic"})
            queued += 1
        return queued

    async def run_manual(self, context: JobContext, artifact: ArtifactRow) -> str:
        requested = context.params.get("analyzers") or []
        configs = context.params.get("config") or {}
        force = bool(context.params.get("force"))
        manifest = [n for n in requested if registry.get(n).input == "manifest"]
        if manifest:
            if len(requested) != len(manifest):
                raise JobFailed("the web application analyzer runs on its own")
            if not registry.get(manifest[0]).can_process(artifact.file_type or ("DIRECTORY" if artifact.kind == "directory" else None), False):
                raise JobFailed("the web application analyzer runs on a directory or a filesystem")
            async with self.runner.sessions() as session:
                tree = await Tree.load(session, context.project_id)
            node = tree.nodes.get(artifact.id)
            app = webapp_for(tree, node) if node else None
            if app is None:
                raise JobFailed("no web content or web server was found here")
            stats = await self.execute_webapps(context, [app], force=force)
            if stats["failed"]:
                raise JobFailed("; ".join(stats["errors"][:3]) or "analysis failed")
            return f"Web application: {len(app.files)} files analyzed ({stats['cached']} from cache)"
        if not artifact.storage_path or not artifact.sha256:
            raise JobFailed(f"{artifact.kind} artifacts have no content to analyze")
        items = []
        for name in requested:
            analyzer = registry.get(name)
            if not analyzer.can_process(artifact.file_type, True):
                raise JobFailed(f"{analyzer.title} does not support {artifact.file_type or 'this'} artifacts")
            if analyzer.runner == "ghidra" and context.tool != GHIDRA_TOOL:
                raise JobFailed("Ghidra runs in its own job; start it on its own")
            if not analyzer.available():
                raise JobFailed(f"{analyzer.title} is not available: {', '.join(analyzer.missing())} missing")
            config = analyzer.clean_config(configs.get(name))
            if name == "config-analyzer" and config.get("format") == "auto":
                # The path decides when it is a known file (/etc/shadow), the content otherwise.
                config["format"] = format_for_path(artifact.path, artifact.name) or "auto"
            items.append(WorkItem(artifact.id, artifact.sha256, artifact.storage_path, analyzer, config, artifact.file_type, artifact.architecture))
        items = await self._prepare(items)
        stats = await self.execute(context, items, force=force)
        if stats["failed"] and not stats["complete"]:
            raise JobFailed("; ".join(stats["errors"][:3]) or "analysis failed")
        names = ", ".join(i.analyzer.title for i in items)
        return f"{names}: {stats['complete']} complete ({stats['cached']} from cache), {stats['failed']} failed"

    async def run_yara(self, context: JobContext, artifact: ArtifactRow) -> str:
        """YARA over one artifact, or over it and everything extracted from it (a filesystem, the whole firmware)."""
        analyzer = registry.ANALYZERS["yara"]
        if not analyzer.available():
            raise JobFailed("YARA is not installed (pip install yara-python)")
        config = analyzer.clean_config((context.params.get("config") or {}).get("yara"))
        targets = []
        if artifact.storage_path and artifact.sha256:
            targets.append((artifact.id, artifact.sha256, artifact.storage_path, artifact.file_type))
        if context.params.get("recursive"):
            async with self.runner.sessions() as session:
                tree = await Tree.load(session, context.project_id)
            node = tree.nodes.get(artifact.id)
            for n in tree.descendants(node) if node else []:
                if n.storage_path and n.sha256 and n.kind != "directory":
                    targets.append((n.id, n.sha256, n.storage_path, n.file_type))
        if not targets:
            raise JobFailed("nothing here has content to scan")
        items = await self._prepare([WorkItem(t[0], t[1], t[2], analyzer, dict(config), t[3]) for t in targets])
        context.log(f"YARA: {len(items)} artifacts, rule set {items[0].config['ruleset'][:12]}")
        stats = await self.execute(context, items, force=bool(context.params.get("force")))
        if stats["failed"] and not stats["complete"]:
            raise JobFailed("; ".join(stats["errors"][:3]) or "YARA failed")
        async with self.runner.sessions() as session:
            matched = await session.scalar(
                select(func.count()).select_from(FindingRow).where(FindingRow.artifact_id.in_([t[0] for t in targets]), FindingRow.source == "yara")
            )
        return f"YARA scanned {len(items)} artifacts ({stats['cached']} from cache): {matched or 0} matches, {stats['failed']} failed"

    async def active_ruleset(self) -> tuple[str, Path]:
        """Built-in rules plus every enabled custom rule file, written once and named by its hash."""
        async with self.runner.sessions() as session:
            custom = (await session.execute(select(YaraRuleRow.name, YaraRuleRow.source).where(YaraRuleRow.enabled.is_(True)))).all()
        sources = yara_store.builtin_sources()
        for name, source in custom:
            sources[yara_store.namespace(name)] = source
        return await asyncio.to_thread(yara_store.write_ruleset, self.settings.data_dir, sources)

    async def _prepare(self, items: list[WorkItem]) -> list[WorkItem]:
        """Resolves analyzer resources: YARA items get the active rule set (its hash joins the cache key)."""
        if any("yara-rules" in i.analyzer.resources for i in items):
            digest, path = await self.active_ruleset()
            for item in items:
                if "yara-rules" in item.analyzer.resources:
                    item.config = {**item.config, "ruleset": digest}
                    item.resources = {"rules_file": str(path)}
        return items

    async def execute_webapps(self, context: JobContext, apps: list[WebApp], *, force: bool = False) -> dict[str, Any]:
        analyzer = registry.ANALYZERS["web-analyzer"]
        work = Path(tempfile.mkdtemp(prefix="webapp-", dir=self.runner.files.project_dir(context.project_id)))
        try:
            items = []
            for i, app in enumerate(apps):
                if app.truncated:
                    context.log(f"{app.anchor.path}: more than {len(app.files)} files; the rest were not analyzed")
                manifest = await asyncio.to_thread(app.write_manifest, work / f"manifest-{i}.json", lambda p: self.runner.files.resolve(context.project_id, p))
                items.append(WorkItem(app.anchor.id, app.digest(), "", analyzer, {}, app.anchor.file_type, input_path=manifest))
            return await self.execute(context, items, force=force)
        finally:
            await asyncio.to_thread(shutil.rmtree, work, True)

    # --- Execution --------------------------------------------------------------------

    async def execute(self, context: JobContext, items: list[WorkItem], *, force: bool = False) -> dict[str, Any]:
        files = self.runner.files
        stats: dict[str, Any] = {"complete": 0, "cached": 0, "ran": 0, "failed": 0, "errors": []}
        if not items:
            return stats
        started = now_ms()
        by_key: dict[str, list[WorkItem]] = {}
        for item in items:
            by_key.setdefault(item.key, []).append(item)

        rows: list[dict[str, Any]] = []
        to_run: dict[str, WorkItem] = {}
        for key, group in by_key.items():
            if not force and self.cache.has(key):
                for item in group:
                    rows.append(self._row(context, item, status="complete", cached=True, started=started, ended=now_ms(), exit_code=0))
                stats["cached"] += len(group)
            else:
                to_run[key] = group[0]
        if rows:
            context.log(f"{len(rows)} results reused from the cache")
        total = len(to_run)
        done = 0

        ghidra_items = {k: i for k, i in to_run.items() if i.analyzer.runner == "ghidra"}
        to_run = {k: i for k, i in to_run.items() if i.analyzer.runner != "ghidra"}
        for key, item in ghidra_items.items():
            await self._execute_ghidra(context, key, item, started, rows, stats)
            done += 1
            context.report(done / max(total, 1))

        if to_run:
            context.log(f"Running {len(to_run)} analyses in the sandbox")
            work = Path(tempfile.mkdtemp(prefix="analysis-", dir=files.project_dir(context.project_id)))
            tasks = []
            for key, item in to_run.items():
                try:
                    path = item.input_path or files.resolve(context.project_id, item.storage_path)
                except ValueError:
                    continue
                tasks.append(Task(key, item.analyzer.name, path, item.config, item.resources))

            def on_done(outcome: TaskOutcome) -> None:
                nonlocal done
                done += 1
                context.report(done / max(total, 1))
                if not outcome.ok:
                    item = to_run[outcome.id]
                    context.log(f"{item.analyzer.title} failed on {item.artifact_id}: {outcome.error}")

            try:
                outcomes = await asyncio.to_thread(run_tasks, tasks, work, self.limits, on_task_done=on_done)
                for key, outcome in outcomes.items():
                    group = by_key[key]
                    ended = now_ms()
                    task_started = max(started, ended - int(outcome.seconds * 1000))
                    if outcome.ok and outcome.output is not None:
                        try:
                            data = await asyncio.to_thread(outcome.output.read_bytes)
                            output_hash = await asyncio.to_thread(self.cache.put_raw, key, data)
                            summary = group[0].analyzer.summarize(self.cache.get(key) or {})
                        except Exception as exc:  # a result that does not parse is a failed result
                            outcome = TaskOutcome(key, False, error=f"unreadable result: {type(exc).__name__}", exit_code=outcome.exit_code)
                        else:
                            for item in group:
                                rows.append(
                                    self._row(context, item, status="complete", cached=False, started=task_started, ended=ended,
                                              exit_code=0, output_hash=output_hash, summary=summary)  # fmt: skip
                                )
                            stats["ran"] += 1
                            continue
                    for item in group:
                        rows.append(self._row(context, item, status="failed", cached=False, started=task_started, ended=ended, exit_code=outcome.exit_code, error=outcome.error))
                    stats["errors"].append(f"{group[0].analyzer.title}: {outcome.error}")
            finally:
                await asyncio.to_thread(shutil.rmtree, work, True)

        # Rows for cached results need their summary and output hash too.
        for row in rows:
            if row["cached"] and row["status"] == "complete":
                analyzer = registry.get(row["analyzer"])
                result = await asyncio.to_thread(self.cache.get, row["cache_key"])
                row["summary"] = clean(analyzer.summarize(result or {}))
                row["output_hash"] = await asyncio.to_thread(self.cache.output_hash, row["cache_key"])
        stats["complete"] = sum(1 for r in rows if r["status"] == "complete")
        stats["failed"] = sum(1 for r in rows if r["status"] == "failed")
        await self._save(context.project_id, rows)
        return stats

    async def _execute_ghidra(self, context: JobContext, key: str, item: WorkItem, started: int, rows: list[dict[str, Any]], stats: dict[str, Any]) -> None:
        """Runs Ghidra headless on one file (spec section 16) and stores the normalized export like any other result."""
        files = self.runner.files
        group = [item]
        task_started = now_ms()
        language = base = None
        if item.file_type not in ("ELF", "PE"):
            arch = item.config.get("arch", "auto")
            if arch == "auto":
                arch = DETECTED.get(item.architecture or "")
            if not arch or arch not in ARCHES:
                error = "the architecture of this raw image is unknown; choose one and run Ghidra again"
                rows.append(self._row(context, item, status="failed", cached=False, started=task_started, ended=now_ms(), exit_code=None, error=error))
                stats["errors"].append(f"Ghidra: {error}")
                return
            language, base = ARCHES[arch].ghidra, int(item.config.get("base_address") or 0)
        work = Path(tempfile.mkdtemp(prefix="ghidra-", dir=files.project_dir(context.project_id)))
        context.log(f"Ghidra {self.ghidra.version}: importing and analyzing (timeout {self.settings.ghidra_timeout_s} s)")
        try:
            path = files.resolve(context.project_id, item.storage_path)
            raw, record = await asyncio.to_thread(ghidra_tool.run, self.ghidra, path, work, item.config, self.ghidra_limits, language=language, base=base)
            result = ghidra_tool.normalize(raw, ghidra_label=self.ghidra.label, record=record)
            data = json.dumps(result, separators=(",", ":"), allow_nan=False).encode()
            if len(data) > self.settings.analysis_max_result_bytes:
                raise GhidraError(f"result is {len(data):,} bytes, over the {self.settings.analysis_max_result_bytes:,} byte limit; lower decompile_limit")
            output_hash = await asyncio.to_thread(self.cache.put_raw, key, data)
            summary = item.analyzer.summarize(result)
        except (GhidraError, ValueError, OSError) as exc:
            error = str(exc)[:500]
            context.log(f"Ghidra failed: {error}")
            rows.append(self._row(context, item, status="failed", cached=False, started=task_started, ended=now_ms(), exit_code=None, error=error))
            stats["errors"].append(f"Ghidra: {error}")
            return
        finally:
            await asyncio.to_thread(shutil.rmtree, work, True)
        context.log(f"Ghidra finished in {record.seconds:.1f} s: {result['counts']['functions']} functions, {result['counts']['decompiled']} decompiled")
        for member in group:
            rows.append(self._row(context, member, status="complete", cached=False, started=task_started, ended=now_ms(), exit_code=record.exit_code, output_hash=output_hash, summary=summary))
        stats["ran"] += 1

    def _row(
        self,
        context: JobContext,
        item: WorkItem,
        *,
        status: str,
        cached: bool,
        started: int,
        ended: int,
        exit_code: int | None,
        output_hash: str | None = None,
        summary: dict[str, Any] | None = None,
        error: str | None = None,
    ) -> dict[str, Any]:
        return {
            "id": new_id("res_"),
            "project_id": context.project_id,
            "artifact_id": item.artifact_id,
            "job_id": context.job_id,
            "analyzer": item.analyzer.name,
            "analyzer_version": item.analyzer.version,
            "tool": item.analyzer.name,
            "tool_version": item.analyzer.tool_version()[:255],
            "config": item.config,
            "config_hash": registry.config_hash(item.config),
            "input_sha256": item.sha256,
            "cache_key": item.key,
            "status": status,
            "error": error,
            "exit_code": exit_code,
            "output_hash": output_hash,
            "cached": cached,
            "started_at": started,
            "ended_at": ended,
            "summary": clean(summary or {}),
        }

    async def _save(self, project_id: str, rows: list[dict[str, Any]]) -> None:
        if not rows:
            return
        async with self.runner.sessions() as session:
            ids = {r["artifact_id"] for r in rows}
            existing = set(
                (await session.scalars(select(ArtifactRow.id).where(ArtifactRow.project_id == project_id, ArtifactRow.id.in_(ids)))).all()
            )
            # Discovery may have replaced the artifacts while this job ran; drop rows for artifacts that are gone.
            rows = [r for r in rows if r["artifact_id"] in existing]
            for start in range(0, len(rows), 500):
                chunk = rows[start : start + 500]
                pairs = [(r["artifact_id"], r["analyzer"]) for r in chunk]
                for artifact_id, analyzer in pairs:
                    await session.execute(
                        delete(AnalysisResultRow).where(AnalysisResultRow.artifact_id == artifact_id, AnalysisResultRow.analyzer == analyzer)
                    )
                session.add_all(AnalysisResultRow(**r) for r in chunk)
            await self._apply_architecture(session, rows)
            await self._derive(session, project_id, rows)
            await session.commit()

    async def _derive(self, session: AsyncSession, project_id: str, rows: list[dict[str, Any]]) -> None:
        """Findings (spec 42), search entries (45) and DEPENDS_ON edges (24) for the results just saved.
        Old ones for the same artifact and analyzer are replaced, so they always match the stored result."""
        rows = [r for r in rows if r["analyzer"] in derive.DERIVED]
        if not rows:
            return
        now = now_ms()
        deps: dict[str, list[str]] = {}
        findings: list[dict[str, Any]] = []
        entries: list[dict[str, Any]] = []
        by_analyzer: dict[str, list[str]] = {}
        for r in rows:
            by_analyzer.setdefault(r["analyzer"], []).append(r["artifact_id"])
        for analyzer, ids in by_analyzer.items():
            for start in range(0, len(ids), 1000):
                chunk = ids[start : start + 1000]
                await session.execute(delete(FindingRow).where(FindingRow.source == analyzer, FindingRow.artifact_id.in_(chunk)))
                await session.execute(delete(SearchEntryRow).where(SearchEntryRow.source == analyzer, SearchEntryRow.artifact_id.in_(chunk)))
        for r in rows:
            if r["status"] != "complete":
                continue
            result = await asyncio.to_thread(self.cache.get, r["cache_key"])
            if not result:
                continue
            base = {"project_id": project_id, "artifact_id": r["artifact_id"], "source": r["analyzer"]}
            for f in derive.findings_for(r["analyzer"], result):
                findings.append(clean({**base, **f, "result_id": r["id"], "created_at": now}))
            for e in derive.entries_for(r["analyzer"], result):
                entries.append(clean({**base, **e}))
            if r["analyzer"] == "elf-analyzer":
                deps[r["artifact_id"]] = [str(d) for d in (result.get("dependencies") or [])][:256]
        for start in range(0, len(findings), 1000):
            await session.execute(insert(FindingRow), findings[start : start + 1000])
        for start in range(0, len(entries), 2000):
            await session.execute(insert(SearchEntryRow), entries[start : start + 2000])
        if deps:
            tree = await Tree.load(session, project_id)
            await link_dependencies(session, project_id, tree, deps)

    async def _apply_architecture(self, session: AsyncSession, rows: list[dict[str, Any]]) -> None:
        """Fills artifact.architecture from ELF headers (always) or metadata detection (when empty)."""
        best: dict[str, tuple[int, str]] = {}
        for r in rows:
            if r["status"] != "complete":
                continue
            arch = (r["summary"] or {}).get("architecture")
            if not arch:
                continue
            if r["analyzer"] == "binary-metadata" and (r["summary"] or {}).get("architecture_confidence") in ("low", "none"):
                continue
            rank = ARCH_SOURCES.index(r["analyzer"]) if r["analyzer"] in ARCH_SOURCES else 99
            if r["artifact_id"] not in best or rank < best[r["artifact_id"]][0]:
                best[r["artifact_id"]] = (rank, arch)
        for artifact_id, (rank, arch) in best.items():
            row = await session.get(ArtifactRow, artifact_id)
            if row is None:
                continue
            if rank == 0 or not row.architecture:
                row.architecture = str(arch)[:64]


async def active_analysis(session: AsyncSession, project_id: str, tool: str) -> JobRow | None:
    return (
        await session.scalars(select(JobRow).where(JobRow.project_id == project_id, JobRow.tool == tool, JobRow.status.in_(("queued", "running"))))
    ).first()
