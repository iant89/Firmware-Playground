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
import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.analysis import registry
from app.analysis.cache import AnalysisCache
from app.analysis.sandbox import AnalysisLimits, Task, TaskOutcome, run_tasks
from app.config import Settings
from app.db.models import AnalysisResultRow, ArtifactRow, JobRow
from app.ids import new_id, now_ms
from app.jobs.discovery import clean
from app.jobs.runner import ANALYZE_ARTIFACT_TOOL, ANALYZE_FIRMWARE_TOOL, DISCOVERY_TOOL, JobContext, JobFailed, JobRunner

ARCH_SOURCES = ("elf-analyzer", "binary-metadata")


@dataclass
class WorkItem:
    artifact_id: str
    sha256: str
    storage_path: str
    analyzer: registry.Analyzer
    config: dict[str, Any]

    @property
    def key(self) -> str:
        return registry.cache_key(self.sha256, self.analyzer, self.config)


class AnalysisService:
    def __init__(self, settings: Settings, runner: JobRunner) -> None:
        self.settings = settings
        self.runner = runner
        self.cache = AnalysisCache(settings.data_dir)
        runner.handlers[ANALYZE_FIRMWARE_TOOL] = self.run_plan
        runner.handlers[ANALYZE_ARTIFACT_TOOL] = self.run_manual
        if settings.auto_analysis:
            runner.after_complete.setdefault(DISCOVERY_TOOL, []).append(self.queue_after_discovery)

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
                items.append(WorkItem(row.id, row.sha256 or "", row.storage_path or "", analyzer, analyzer.clean_config(None)))
        context.log(f"Analysis plan: {len(items)} analyzer runs over {len({i.artifact_id for i in items})} artifacts")
        if skipped:
            context.log(f"Plan capped at {limit} runs; {skipped} more were skipped (FP_ANALYSIS_AUTO_MAX_ARTIFACTS)")
        stats = await self.execute(context, items)
        extra = f" {skipped} skipped by the plan limit." if skipped else ""
        return (
            f"{stats['complete']} analyses complete ({stats['cached']} from cache, {stats['ran']} run), "
            f"{stats['failed']} failed.{extra}"
        )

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
            items.append(WorkItem(artifact.id, artifact.sha256, artifact.storage_path, analyzer, analyzer.clean_config(configs.get(name))))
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

        if to_run:
            context.log(f"Running {total} analyses in the sandbox")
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
