"""Basic job system.

Jobs are rows in PostgreSQL, so their state survives a restart. A small pool of
asyncio workers takes job ids from an in-process queue. Heavy work runs on a
thread so the event loop stays responsive. Progress is published to the
WebSocket hub.

Not yet implemented (later phases): retries, priorities, cancellation, timeouts,
resource limits, and job dependencies.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from pathlib import Path
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.analysis.hashing import hash_file
from app.db.models import ArtifactRow, JobRow
from app.ids import now_ms
from app.jobs.serialize import job_out
from app.storage.files import FileStore
from app.websocket.hub import Hub

log = logging.getLogger(__name__)

HASH_TOOL = "hash-firmware"
PROGRESS_INTERVAL_S = 0.25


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
        self._tasks: list[asyncio.Task[None]] = []

    async def start(self) -> None:
        await self._recover()
        self._tasks = [asyncio.create_task(self._worker(), name=f"job-worker-{i}") for i in range(self._worker_count)]

    async def stop(self) -> None:
        for task in self._tasks:
            task.cancel()
        for task in self._tasks:
            with contextlib.suppress(asyncio.CancelledError):
                await task
        self._tasks = []

    async def submit(self, job_id: str) -> None:
        await self._queue.put(job_id)

    async def _recover(self) -> None:
        """Requeues jobs left queued by a previous run; fails any that were mid-run."""
        async with self._sessions() as session:
            await session.execute(
                update(JobRow)
                .where(JobRow.status == "running")
                .values(status="failed", ended_at=now_ms(), error="Interrupted by a server restart")
            )
            queued = (await session.scalars(select(JobRow.id).where(JobRow.status == "queued"))).all()
            await session.commit()
        for job_id in queued:
            await self._queue.put(job_id)

    async def _worker(self) -> None:
        while True:
            job_id = await self._queue.get()
            try:
                await self._run(job_id)
            except Exception:  # keep the worker alive; the job itself is marked failed below
                log.exception("job %s crashed", job_id)
                await self._finish(job_id, ok=False, error="Unexpected internal error", output=None)

    async def _run(self, job_id: str) -> None:
        async with self._sessions() as session:
            job = await session.get(JobRow, job_id)
            if job is None:
                return
            artifact = await session.get(ArtifactRow, job.artifact_id)
            if artifact is None:
                await self._finish(job_id, ok=False, error="Artifact no longer exists", output=None)
                return
            job.status = "running"
            job.started_at = now_ms()
            job.logs = [*job.logs, f"Hashing {artifact.path} ({artifact.size} bytes)"]
            await session.commit()
            project_id, artifact_path, artifact_id = job.project_id, artifact.path, artifact.id
        await self._publish(job_id)

        path: Path = self._files.project_dir(project_id) / artifact_path
        reported = {"progress": 0.0}
        ticker = asyncio.create_task(self._tick(job_id, reported))
        try:
            digest = await asyncio.to_thread(hash_file, path, lambda p: reported.__setitem__("progress", p))
        except OSError as exc:
            await self._cancel(ticker)
            await self._finish(job_id, ok=False, error=f"Could not read firmware: {exc}", output=None, artifact_id=artifact_id)
            return
        await self._cancel(ticker)

        async with self._sessions() as session:
            row = await session.get(ArtifactRow, artifact_id)
            if row is not None:
                row.size = digest.size
                row.md5, row.sha1, row.sha256 = digest.md5, digest.sha1, digest.sha256
                row.entropy = digest.entropy
                row.mime = digest.mime
                row.analysis_status = "complete"
            await session.commit()
        await self._finish(
            job_id,
            ok=True,
            error=None,
            output=f"SHA-256 computed over {digest.size:,} bytes; entropy {digest.entropy:.3f} bits/byte",
            artifact_id=artifact_id,
        )

    async def _tick(self, job_id: str, reported: dict[str, Any]) -> None:
        """Publishes progress at a fixed rate, so a fast job cannot flood the socket."""
        last = -1.0
        while True:
            await asyncio.sleep(PROGRESS_INTERVAL_S)
            value = reported["progress"]
            if value != last:
                last = value
                async with self._sessions() as session:
                    job = await session.get(JobRow, job_id)
                    if job is not None:
                        job.progress = value
                        await session.commit()
                await self._publish(job_id)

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
            job.logs = [*job.logs, "Completed" if ok else f"Failed: {error}"]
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
