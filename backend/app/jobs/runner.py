"""Basic job system.

Jobs are rows in PostgreSQL, so their state survives a restart. A small pool of
asyncio workers takes job ids from an in-process queue. Heavy work runs on a
thread so the event loop stays responsive. Progress and log lines are published
to the WebSocket hub.

Each job's `tool` picks a handler. Phase 1 has `hash-firmware`; Phase 2 adds
`discover-firmware`, which is queued automatically after hashing. Phase 3 adds
`analyze-firmware` (the automatic plan, queued after discovery) and
`analyze-artifact` (analyzers a user runs on one artifact). Phase 4 adds
`analyze-ghidra`, which runs in its own lane (see `add_lane`): a dedicated
worker with its own queue, so a long Ghidra run never holds up discovery or
the other analyzers.

Not yet implemented (later phases): retries, priorities, cancellation, timeouts,
resource limits per job, and job dependencies. Extraction subprocesses do have
their own limits; see app/discovery/sandbox.py.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.analysis.hashing import hash_file
from app.db.models import ArtifactRow, JobRow
from app.ids import new_id, now_ms
from app.jobs.serialize import job_out
from app.storage.files import FileStore
from app.websocket.hub import Hub

log = logging.getLogger(__name__)

HASH_TOOL = "hash-firmware"
DISCOVERY_TOOL = "discover-firmware"
ANALYZE_FIRMWARE_TOOL = "analyze-firmware"
ANALYZE_ARTIFACT_TOOL = "analyze-artifact"
GHIDRA_TOOL = "analyze-ghidra"
YARA_TOOL = "analyze-yara"
PROGRESS_INTERVAL_S = 0.25
MAX_LOG_LINES = 400


class JobFailed(Exception):
    """A handler's way to fail its job with a message for the user."""


@dataclass
class JobContext:
    """What a handler gets: the job, its artifact, and thread-safe progress and log reporting."""

    job_id: str
    project_id: str
    artifact_id: str
    tool: str
    params: dict[str, Any]
    runner: JobRunner
    progress: float = 0.0
    logs: list[str] = field(default_factory=list)

    def report(self, value: float) -> None:
        self.progress = max(self.progress, min(value, 1.0))

    def log(self, line: str) -> None:
        if len(self.logs) < MAX_LOG_LINES:
            self.logs.append(line[:500])
        elif len(self.logs) == MAX_LOG_LINES:
            self.logs.append("(further log lines omitted)")


Handler = Callable[[JobContext, ArtifactRow], Awaitable[str]]


class JobRunner:
    def __init__(
        self,
        sessions: async_sessionmaker[AsyncSession],
        hub: Hub,
        files: FileStore,
        workers: int,
    ) -> None:
        self._sessions = sessions
        self._hub = hub
        self._files = files
        self._worker_count = workers
        self._queue: asyncio.Queue[str] = asyncio.Queue()
        # Dedicated lanes: tool -> lane name, lane name -> (queue, worker count).
        self._lane_of: dict[str, str] = {}
        self._lanes: dict[str, tuple[asyncio.Queue[str], int]] = {}
        self._tasks: list[asyncio.Task[None]] = []
        self.handlers: dict[str, Handler] = {HASH_TOOL: self._hash}
        self.after_hash: Callable[[str, str], Awaitable[None]] | None = None
        # Tools whose failure says nothing about their artifact (a comparison runs on the target firmware but is not its analysis).
        self.keep_artifact_status: set[str] = set()
        # Called with (project_id, artifact_id) after a job of the given tool completes successfully.
        self.after_complete: dict[str, list[Callable[[str, str], Awaitable[None]]]] = {}

    @property
    def sessions(self) -> async_sessionmaker[AsyncSession]:
        return self._sessions

    @property
    def files(self) -> FileStore:
        return self._files

    def add_lane(self, name: str, tools: list[str], workers: int) -> None:
        """Jobs of these tools go to their own queue, served by `workers` dedicated workers. Call before `start`."""
        self._lanes[name] = (asyncio.Queue(), max(1, workers))
        for tool in tools:
            self._lane_of[tool] = name

    def _queue_for(self, tool: str | None) -> asyncio.Queue[str]:
        lane = self._lane_of.get(tool or "")
        return self._lanes[lane][0] if lane else self._queue

    async def start(self) -> None:
        await self._recover()
        self._tasks = [asyncio.create_task(self._worker(self._queue), name=f"job-worker-{i}") for i in range(self._worker_count)]
        for lane, (queue, count) in self._lanes.items():
            self._tasks += [asyncio.create_task(self._worker(queue), name=f"{lane}-worker-{i}") for i in range(count)]

    async def stop(self) -> None:
        for task in self._tasks:
            task.cancel()
        for task in self._tasks:
            with contextlib.suppress(asyncio.CancelledError):
                await task
        self._tasks = []

    async def submit(self, job_id: str, tool: str | None = None) -> None:
        await self._queue_for(tool).put(job_id)

    async def enqueue(self, project_id: str, artifact_id: str, tool: str, params: dict[str, Any] | None = None) -> JobRow:
        """Creates a queued job row and submits it."""
        async with self._sessions() as session:
            job = JobRow(
                id=new_id("job_"),
                project_id=project_id,
                artifact_id=artifact_id,
                tool=tool,
                status="queued",
                progress=0.0,
                created_at=now_ms(),
                logs=["Queued"],
                params=params or {},
            )
            session.add(job)
            await session.commit()
        await self._publish(job.id)
        await self.submit(job.id, tool)
        return job

    async def _recover(self) -> None:
        """Requeues jobs left queued by a previous run; fails any that were mid-run."""
        async with self._sessions() as session:
            await session.execute(
                update(JobRow)
                .where(JobRow.status == "running")
                .values(status="failed", ended_at=now_ms(), error="Interrupted by a server restart")
            )
            queued = (await session.execute(select(JobRow.id, JobRow.tool).where(JobRow.status == "queued").order_by(JobRow.created_at))).all()
            await session.commit()
        for job_id, tool in queued:
            await self._queue_for(tool).put(job_id)

    async def _worker(self, queue: asyncio.Queue[str]) -> None:
        while True:
            job_id = await queue.get()
            try:
                await self._run(job_id)
            except Exception:  # keep the worker alive; the job itself is marked failed below
                log.exception("job %s crashed", job_id)
                await self._finish(job_id, ok=False, error="Unexpected internal error", output=None)

    async def _run(self, job_id: str) -> None:
        async with self._sessions() as session:
            job = await session.get(JobRow, job_id)
            if job is None or job.status != "queued":
                return
            artifact = await session.get(ArtifactRow, job.artifact_id)
            if artifact is None:
                await self._finish(job_id, ok=False, error="Artifact no longer exists", output=None)
                return
            handler = self.handlers.get(job.tool)
            if handler is None:
                await self._finish(job_id, ok=False, error=f"No handler for {job.tool}", output=None)
                return
            job.status = "running"
            job.started_at = now_ms()
            await session.commit()
            context = JobContext(job.id, job.project_id, artifact.id, job.tool, dict(job.params or {}), self, logs=list(job.logs))
        await self._publish(job_id)

        ticker = asyncio.create_task(self._tick(context))
        try:
            output = await handler(context, artifact)
        except JobFailed as exc:
            await self._cancel(ticker)
            failed_artifact = None if context.tool in self.keep_artifact_status else artifact.id
            await self._finish(job_id, ok=False, error=str(exc), output=None, artifact_id=failed_artifact, logs=context.logs)
            return
        except Exception:
            await self._cancel(ticker)
            raise
        await self._cancel(ticker)
        await self._finish(job_id, ok=True, error=None, output=output, logs=context.logs)
        if context.tool == HASH_TOOL and self.after_hash is not None:
            await self.after_hash(context.project_id, artifact.id)
        for callback in self.after_complete.get(context.tool, []):
            try:
                await callback(context.project_id, artifact.id)
            except Exception:
                log.exception("after-complete hook for %s failed", context.tool)

    # --- Handlers ---------------------------------------------------------------------

    async def _hash(self, context: JobContext, artifact: ArtifactRow) -> str:
        storage = artifact.storage_path or artifact.path
        context.log(f"Hashing {storage} ({artifact.size} bytes)")
        path: Path = self._files.project_dir(context.project_id) / storage
        try:
            digest = await asyncio.to_thread(hash_file, path, context.report)
        except OSError as exc:
            raise JobFailed(f"Could not read firmware: {exc}") from exc

        async with self._sessions() as session:
            row = await session.get(ArtifactRow, artifact.id)
            if row is not None:
                row.size = digest.size
                row.md5, row.sha1, row.sha256 = digest.md5, digest.sha1, digest.sha256
                row.entropy = digest.entropy
                row.mime = digest.mime
                row.analysis_status = "complete"
            await session.commit()
        return f"SHA-256 computed over {digest.size:,} bytes; entropy {digest.entropy:.3f} bits/byte"

    # --- Progress -----------------------------------------------------------------------

    async def _tick(self, context: JobContext) -> None:
        """Publishes progress and new log lines at a fixed rate, so a fast job cannot flood the socket."""
        last = (-1.0, -1)
        while True:
            await asyncio.sleep(PROGRESS_INTERVAL_S)
            state = (context.progress, len(context.logs))
            if state != last:
                last = state
                async with self._sessions() as session:
                    job = await session.get(JobRow, context.job_id)
                    if job is not None:
                        job.progress = context.progress
                        job.logs = list(context.logs)
                        await session.commit()
                await self._publish(context.job_id)

    @staticmethod
    async def _cancel(task: asyncio.Task[None]) -> None:
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task

    async def _finish(
        self,
        job_id: str,
        *,
        ok: bool,
        error: str | None,
        output: str | None,
        artifact_id: str | None = None,
        logs: list[str] | None = None,
    ) -> None:
        async with self._sessions() as session:
            job = await session.get(JobRow, job_id)
            if job is None:
                return
            job.status = "complete" if ok else "failed"
            job.progress = 1.0 if ok else job.progress
            job.ended_at = now_ms()
            job.output = output
            job.error = error
            job.logs = [*(logs if logs is not None else job.logs), "Completed" if ok else f"Failed: {error}"]
            if not ok and artifact_id:
                row = await session.get(ArtifactRow, artifact_id)
                if row is not None:
                    row.analysis_status = "failed"
            await session.commit()
        await self._publish(job_id)

    async def _publish(self, job_id: str) -> None:
        async with self._sessions() as session:
            job = await session.get(JobRow, job_id)
            if job is None:
                return
            message = {"type": "job", "job": job_out(job).model_dump()}
            topics = [f"project:{job.project_id}", f"job:{job.id}"]
        self._hub.publish(topics, message)
