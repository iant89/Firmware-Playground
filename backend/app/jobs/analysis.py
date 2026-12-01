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
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.analysis import registry
from app.analysis.cache import AnalysisCache
from app.analysis.code import ARCHES, DETECTED
from app.analysis.sandbox import AnalysisLimits, Task, TaskOutcome, run_tasks
from app.config import Settings
from app.db.models import AnalysisResultRow, ArtifactRow, JobRow
from app.ids import new_id, now_ms
from app.jobs.discovery import clean
from app.jobs.runner import (
    ANALYZE_ARTIFACT_TOOL,
    ANALYZE_FIRMWARE_TOOL,
    DISCOVERY_TOOL,
    GHIDRA_TOOL,
    JobContext,
    JobFailed,
    JobRunner,
)
from app.tools import ghidra as ghidra_tool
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
        context.log(f"Analysis plan: {len(items)} analyzer runs over {len({i.artifact_id for i in items})} artifacts")
        if skipped:
            context.log(f"Plan capped at {limit} runs; {skipped} more were skipped (FP_ANALYSIS_AUTO_MAX_ARTIFACTS)")
        stats = await self.execute(context, items)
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
        if not artifact.storage_path or not artifact.sha256:
            raise JobFailed(f"{artifact.kind} artifacts have no content to analyze")
        requested = context.params.get("analyzers") or []
        configs = context.params.get("config") or {}
        items = []
        for name in requested:
            analyzer = registry.get(name)
            if not analyzer.can_process(artifact.file_type, True):
                raise JobFailed(f"{analyzer.title} does not support {artifact.file_type or 'this'} artifacts")
            if analyzer.runner == "ghidra" and context.tool != GHIDRA_TOOL:
                raise JobFailed("Ghidra runs in its own job; start it on its own")
            items.append(
                WorkItem(artifact.id, artifact.sha256, artifact.storage_path, analyzer, analyzer.clean_config(configs.get(name)), artifact.file_type, artifact.architecture)
            )
        force = bool(context.params.get("force"))
        stats = await self.execute(context, items, force=force)
        if stats["failed"] and not stats["complete"]:
            raise JobFailed("; ".join(stats["errors"][:3]) or "analysis failed")
        names = ", ".join(i.analyzer.title for i in items)
        return f"{names}: {stats['complete']} complete ({stats['cached']} from cache), {stats['failed']} failed"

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
                    path = files.resolve(context.project_id, item.storage_path)
                except ValueError:
                    continue
                tasks.append(Task(key, item.analyzer.name, path, item.config))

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
            await session.commit()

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
