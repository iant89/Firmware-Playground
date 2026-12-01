"""The `discover-firmware` job: runs the discovery engine and stores what it found."""

from __future__ import annotations

import asyncio
from typing import Any

from sqlalchemy import delete, insert, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import Settings
from app.db.models import ArtifactRelationshipRow, ArtifactRow, ExtractionRow, JobRow, SignatureHitRow
from app.discovery.engine import Discovery, DiscoveryConfig, DiscoveryResult
from app.discovery.sandbox import Limits
from app.discovery.signatures import SignatureEngine, load_signatures
from app.ids import now_ms
from app.jobs.runner import DISCOVERY_TOOL, JobContext, JobFailed, JobRunner
from app.tools.binwalk import Binwalk

BATCH = 1000
MAX_DEPTH_LIMIT = 32


class DiscoveryService:
    def __init__(self, settings: Settings, runner: JobRunner) -> None:
        self.settings = settings
        self.runner = runner
        self.signatures = SignatureEngine(load_signatures(settings.signatures_dir))
        self.binwalk = Binwalk.detect(settings.binwalk_path) if settings.binwalk_enabled else Binwalk(None, None)
        runner.handlers[DISCOVERY_TOOL] = self.run
        if settings.auto_discovery:
            runner.after_hash = self.queue_after_hash

    def config(self, params: dict[str, Any]) -> DiscoveryConfig:
        s = self.settings
        depth = params.get("max_depth", s.discovery_max_depth)
        if not isinstance(depth, int) or not 0 <= depth <= MAX_DEPTH_LIMIT:
            depth = s.discovery_max_depth
        return DiscoveryConfig(
            max_depth=depth,
            max_artifacts=s.discovery_max_artifacts,
            max_total_bytes=s.discovery_max_bytes,
            deadline_seconds=s.discovery_timeout_s,
            use_binwalk=self.binwalk.available,
            binwalk_extract=s.binwalk_extract,
            limits=Limits(
                memory_bytes=s.extractor_memory_bytes,
                cpu_seconds=s.extractor_cpu_s,
                wall_seconds=s.extractor_wall_s,
                max_file_bytes=s.extractor_max_file_bytes,
                max_total_bytes=s.discovery_max_bytes,
                max_entries=s.discovery_max_artifacts,
            ),
        )

    async def queue_after_hash(self, project_id: str, artifact_id: str) -> None:
        async with self.runner.sessions() as session:
            if await active_discovery(session, project_id):
                return
        await self.runner.enqueue(project_id, artifact_id, DISCOVERY_TOOL, {"max_depth": self.settings.discovery_max_depth, "trigger": "upload"})

    async def run(self, context: JobContext, root: ArtifactRow) -> str:
        if root.kind != "firmware" or not root.storage_path:
            raise JobFailed("Discovery runs on a project's firmware image")
        files = self.runner.files
        project_dir = files.project_dir(context.project_id)
        firmware = files.resolve(context.project_id, root.storage_path)
        config = self.config(context.params)

        context.log(f"Clearing earlier discovery results; max depth {config.max_depth}")
        await self._clear(context.project_id, root.id)
        await asyncio.to_thread(files.clear_derived, context.project_id)
        if self.binwalk.available:
            context.log(f"Binwalk {self.binwalk.version} available")
        else:
            context.log("Binwalk not installed; using the built-in engine only")

        engine = Discovery(project_dir, self.signatures, self.binwalk, config, log=context.log, progress=context.report)
        result = await asyncio.to_thread(engine.run, root.id, firmware, root.name, root.sha256)
        context.log(f"Saving {len(result.artifacts)} artifacts and {len(result.relationships)} relationships")
        await self._save(context, root.id, result)

        summary = result.root.details.get("summary", {})
        detected = ", ".join(result.root.details.get("detected", [])[:6]) or "no known structures"
        partial = " Stopped early by a limit; see the log." if result.status == "partial" else ""
        return (
            f"{summary.get('artifacts', 0):,} artifacts from {summary.get('extractions', 0):,} extractions; "
            f"detected {detected}.{partial}"
        )

    async def _clear(self, project_id: str, root_id: str) -> None:
        async with self.runner.sessions() as session:
            await session.execute(delete(SignatureHitRow).where(SignatureHitRow.project_id == project_id))
            await session.execute(delete(ArtifactRelationshipRow).where(ArtifactRelationshipRow.project_id == project_id))
            await session.execute(delete(ExtractionRow).where(ExtractionRow.project_id == project_id))
            await session.execute(delete(ArtifactRow).where(ArtifactRow.project_id == project_id, ArtifactRow.id != root_id))
            root = await session.get(ArtifactRow, root_id)
            if root is not None:
                root.details = {}
            await session.commit()

    async def _save(self, context: JobContext, root_id: str, result: DiscoveryResult) -> None:
        project_id = context.project_id
        now = now_ms()
        async with self.runner.sessions() as session:
            artifacts = [
                {
                    "id": a.id,
                    "project_id": project_id,
                    "parent_id": a.parent_id,
                    "kind": a.kind,
                    "file_type": a.file_type,
                    "name": a.name,
                    "path": a.path,
                    "storage_path": a.storage_path,
                    "offset": a.offset,
                    "source_size": a.source_size,
                    "size": a.size,
                    "depth": a.depth,
                    "extraction_id": a.extraction_id,
                    "mime": a.mime,
                    "entropy": a.entropy,
                    "md5": a.md5,
                    "sha1": a.sha1,
                    "sha256": a.sha256,
                    "architecture": a.architecture,
                    "detection": a.detection,
                    "details": a.details,
                    "created_at": a.created_at,
                    "analysis_status": a.analysis_status,
                }
                for a in result.artifacts
            ]
            await _insert(session, ArtifactRow, artifacts)
            await _insert(
                session,
                ExtractionRow,
                [
                    {
                        "id": e.id,
                        "project_id": project_id,
                        "job_id": context.job_id,
                        "parent_artifact_id": e.parent_artifact_id,
                        "format": e.format,
                        "tool": e.tool,
                        "tool_version": e.tool_version,
                        "status": e.status,
                        "error": e.error,
                        "source_offset": e.source_offset,
                        "source_size": e.source_size,
                        "depth": e.depth,
                        "generated_count": len(e.generated),
                        "started_at": e.started_at,
                        "ended_at": e.ended_at,
                        "details": e.details,
                    }
                    for e in result.extractions
                ],
            )
            seen: set[tuple[str, str, str]] = set()
            relationships = []
            for r in result.relationships:
                key = (r.source_id, r.target_id, r.kind)
                if key in seen:
                    continue
                seen.add(key)
                relationships.append(
                    {"project_id": project_id, "source_id": r.source_id, "target_id": r.target_id, "kind": r.kind, "details": r.details, "created_at": now}
                )
            await _insert(session, ArtifactRelationshipRow, relationships)
            await _insert(
                session,
                SignatureHitRow,
                [
                    {
                        "project_id": project_id,
                        "artifact_id": h.artifact_id,
                        "offset": h.offset,
                        "size": h.size,
                        "signature": h.signature[:64],
                        "label": h.label[:64],
                        "category": h.category[:32],
                        "description": h.description,
                        "confidence": h.confidence,
                        "provider": h.provider,
                        "details": h.details,
                    }
                    for h in result.hits
                ],
            )
            root = await session.get(ArtifactRow, root_id)
            if root is not None:
                update = result.root
                root.file_type = update.file_type or root.file_type
                root.detection = clean(update.detection)
                root.architecture = update.architecture
                root.details = clean(update.details)
                root.analysis_status = "complete" if result.status == "complete" else "partial"
            await session.commit()


def clean(value: Any) -> Any:
    """PostgreSQL text cannot hold NUL or lone surrogates, and hostile names contain both."""
    if isinstance(value, str):
        return value.replace("\x00", "").encode("utf-8", "replace").decode("utf-8")
    if isinstance(value, dict):
        return {clean(k): clean(v) for k, v in value.items()}
    if isinstance(value, list):
        return [clean(v) for v in value]
    return value


async def _insert(session: AsyncSession, model: Any, rows: list[dict[str, Any]]) -> None:
    rows = [clean(row) for row in rows]
    for start in range(0, len(rows), BATCH):
        await session.execute(insert(model), rows[start : start + BATCH])


async def active_discovery(session: AsyncSession, project_id: str) -> JobRow | None:
    return (
        await session.scalars(
            select(JobRow).where(
                JobRow.project_id == project_id, JobRow.tool == DISCOVERY_TOOL, JobRow.status.in_(("queued", "running"))
            )
        )
    ).first()
