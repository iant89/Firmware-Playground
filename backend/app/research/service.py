"""API side of Phase 7: queues research runs, stages their inputs, and collects results from the worker.

The API never runs QEMU, GDB or angr. A run is a job in its own `research` lane; its handler
re-checks that the worker is alive and isolated, copies the binary (and the extracted root
filesystem it lives in) into the spool, waits for the worker's result while relaying its progress,
then stores the result under the project directory and derives findings from what the program did.
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import time
from pathlib import Path
from typing import Any

from sqlalchemy import delete, insert, select

from app.config import Settings
from app.db.models import ArtifactRow, FindingRow, ResearchRunRow
from app.ids import new_id, now_ms
from app.jobs.discovery import clean
from app.jobs.intelligence import Tree
from app.jobs.runner import JobContext, JobFailed, JobRunner
from app.research import syscalls
from app.research.spool import Spool, SpoolError

EMULATE_TOOL = "research-emulate"
SYMBOLIC_TOOL = "research-symbolic"
FINDING_SOURCE = "emulation"
ROOT_TYPES = ("FILESYSTEM",)
FILE_KINDS = ("file", "payload")
POLL_S = 0.3


class NotReady(Exception):
    """The research worker cannot take this run; the message says why."""


class ResearchService:
    def __init__(self, settings: Settings, runner: JobRunner) -> None:
        self.settings = settings
        self.runner = runner
        self.spool = Spool(settings.research_spool or (settings.data_dir / "research-spool"))
        if settings.research_enabled:
            self.spool.ensure()
        runner.add_lane("research", [EMULATE_TOOL, SYMBOLIC_TOOL], settings.research_workers)
        runner.handlers[EMULATE_TOOL] = self.run
        runner.handlers[SYMBOLIC_TOOL] = self.run

    # --- Worker status ----------------------------------------------------------------

    def status(self) -> dict[str, Any]:
        """The worker's last heartbeat, whether it is fresh and isolated, and what each run kind needs."""
        s = self.settings
        if not s.research_enabled:
            return {"enabled": False, "online": False, "isolated": False, "reasons": ["Disabled by FP_RESEARCH_ENABLED=false."],
                    "tools": {}, "isolation": None, "ready": {"emulate": False, "gdb": False, "symbolic": False}, "spool": None}  # fmt: skip
        beat = self.spool.heartbeat()
        reasons: list[str] = []
        online = False
        age = None
        if beat is None:
            reasons.append("The research worker is not running. Start it with `docker compose --profile research up` (see README).")
        else:
            try:
                age = max(0.0, time.time() - float(beat.get("updated") or 0))
            except (TypeError, ValueError):
                age = None
            online = age is not None and age <= s.research_heartbeat_max_age_s
            if not online:
                reasons.append(f"The research worker has not reported for {int(age or 0)} s.")
        isolation = (beat or {}).get("isolation") if isinstance((beat or {}).get("isolation"), dict) else None
        isolated = bool(online and isolation and isolation.get("isolated") is True)
        if online and not isolated:
            failing = ", ".join(str(f) for f in (isolation or {}).get("failing") or []) or "unknown"
            reasons.append(f"The research worker is not isolated ({failing}). Emulation stays off until every required check passes.")
        raw_tools = (beat or {}).get("tools")
        tools = raw_tools if isinstance(raw_tools, dict) else {}

        def has(name: str) -> bool:
            tool = tools.get(name)
            return isinstance(tool, dict) and tool.get("installed") is True

        ready = {"emulate": isolated and has("qemu-user"), "gdb": isolated and has("qemu-user") and has("gdb"), "symbolic": isolated and has("angr")}
        if isolated and not has("qemu-user"):
            reasons.append("QEMU user-mode emulation is not installed in the research worker.")
        if isolated and not has("angr"):
            reasons.append("angr is not installed in the research worker (build it with FP_WITH_ANGR=true).")
        return clean({
            "enabled": True, "online": online, "isolated": isolated, "age_s": None if age is None else round(age, 1),
            "worker": {k: (beat or {}).get(k) for k in ("worker_id", "version", "started", "busy", "boundary")} if beat else None,
            "isolation": isolation, "tools": tools, "ready": ready, "reasons": reasons, "spool": str(self.spool.root),
        })  # fmt: skip

    def require(self, kind: str) -> dict[str, Any]:
        status = self.status()
        if not status["ready"].get(kind):
            raise NotReady(" ".join(status["reasons"]) or f"{kind} is not available in the research worker.")
        return status

    # --- Queueing ------------------------------------------------------------------------

    async def context_for(self, project_id: str, artifact: ArtifactRow) -> dict[str, Any]:
        """Where a binary would run: its root filesystem and its path inside it."""
        async with self.runner.sessions() as session:
            tree = await Tree.load(session, project_id)
        node = tree.nodes.get(artifact.id)
        root = tree.container(node) if node else None
        if root is not None and (root.id == artifact.id or root.file_type not in ROOT_TYPES):
            root = None
        return {"rootfs": {"id": root.id, "name": root.name, "path": root.path} if root else None, "guest_path": artifact.path if root else f"/{artifact.name}"}

    async def queue(self, project_id: str, artifact: ArtifactRow, kind: str, config: dict[str, Any], *, rootfs_id: str | None, title: str) -> ResearchRunRow:
        self.require("gdb" if kind == "emulate" and config.get("gdb") else kind)
        run = ResearchRunRow(
            id=new_id("run_"), project_id=project_id, artifact_id=artifact.id, rootfs_artifact_id=rootfs_id, kind=kind, status="queued",
            title=title[:255], config=config, summary={}, worker={}, created_at=now_ms(),
        )  # fmt: skip
        async with self.runner.sessions() as session:
            session.add(run)
            await session.commit()
        job = await self.runner.enqueue(project_id, artifact.id, EMULATE_TOOL if kind == "emulate" else SYMBOLIC_TOOL, {"run_id": run.id})
        async with self.runner.sessions() as session:
            row = await session.get(ResearchRunRow, run.id)
            if row is not None:
                row.job_id = job.id
                await session.commit()
                run = row
        return run

    async def cancel(self, run: ResearchRunRow) -> None:
        if run.status == "queued":
            # Not handed to the worker yet: the job handler sees the status and stops.
            async with self.runner.sessions() as session:
                row = await session.get(ResearchRunRow, run.id)
                if row is not None and row.status == "queued":
                    row.status, row.error, row.ended_at = "cancelled", "Cancelled before it started", now_ms()
                    await session.commit()
            return
        await asyncio.to_thread(self.spool.cancel, run.id)

    # --- Job handler -------------------------------------------------------------------

    async def run(self, context: JobContext, artifact: ArtifactRow) -> str:
        run_id = str(context.params.get("run_id") or "")
        async with self.runner.sessions() as session:
            run = await session.get(ResearchRunRow, run_id)
            if run is None:
                raise JobFailed("research run not found")
            if run.status == "cancelled":
                return "Cancelled before it started"
            run.status, run.started_at = "running", now_ms()
            await session.commit()
            kind, config, rootfs_id = run.kind, dict(run.config or {}), run.rootfs_artifact_id
        try:
            status = self.require("gdb" if kind == "emulate" and config.get("gdb") else kind)
            request = await self._request(context, artifact, kind, config, rootfs_id)
            await asyncio.to_thread(self.spool.submit, run_id, request)
            context.log(f"Handed to research worker {((status.get('worker') or {}).get('worker_id')) or ''}".strip())
            result = await self._wait(context, run_id, kind, config)
        except NotReady as exc:
            await self._fail(run_id, "refused", str(exc))
            raise JobFailed(str(exc)) from exc
        except (JobFailed, SpoolError, OSError, ValueError) as exc:
            await self._fail(run_id, "failed", str(exc)[:500])
            raise JobFailed(str(exc)[:500]) from exc
        finally:
            await asyncio.to_thread(self._cleanup, run_id)
        return await self._store(context, artifact, run_id, kind, result)

    async def _request(self, context: JobContext, artifact: ArtifactRow, kind: str, config: dict[str, Any], rootfs_id: str | None) -> dict[str, Any]:
        if not artifact.storage_path or not artifact.sha256:
            raise JobFailed("this artifact has no content to run")
        s = self.settings
        files = self.runner.files
        blobs: dict[str, str] = {artifact.sha256: artifact.storage_path}
        manifest = None
        guest = f"/{artifact.name}"
        if kind == "emulate" and rootfs_id:
            async with self.runner.sessions() as session:
                tree = await Tree.load(session, context.project_id)
                root = tree.nodes.get(rootfs_id)
                if root is None:
                    raise JobFailed("the root filesystem artifact no longer exists")
                members = tree.inside_container(root)
                if len(members) > s.research_rootfs_max_entries:
                    raise JobFailed(f"the root filesystem has {len(members):,} entries, over the {s.research_rootfs_max_entries:,} limit")
                ids = [m.id for m in members]
                details: dict[str, dict[str, Any]] = {}
                for start in range(0, len(ids), 2000):
                    rows = (await session.execute(select(ArtifactRow.id, ArtifactRow.details).where(ArtifactRow.id.in_(ids[start : start + 2000])))).all()
                    details.update({i: d or {} for i, d in rows})
            manifest = []
            total = 0
            for m in members:
                d = details.get(m.id, {})
                mode = d.get("mode") if isinstance(d.get("mode"), int) else None
                if m.kind == "directory":
                    manifest.append({"path": m.path, "kind": "directory"})
                elif m.kind in FILE_KINDS and m.storage_path and m.sha256:
                    total += m.size or 0
                    blobs[m.sha256] = m.storage_path
                    manifest.append({"path": m.path, "kind": "file", "blob": m.sha256, "mode": mode if mode is not None else 0o644})
                elif m.kind in ("symlink", "hardlink") and d.get("link_target"):
                    manifest.append({"path": m.path, "kind": m.kind, "target": str(d["link_target"])})
            if total > s.research_rootfs_max_bytes:
                raise JobFailed(f"the root filesystem holds {total:,} bytes, over the {s.research_rootfs_max_bytes:,} byte limit")
            guest = artifact.path
            context.log(f"Root filesystem {root.path}: {len(manifest):,} entries, {total:,} bytes")
        target = self.spool.root / "inputs" / f"{_task(context)}"
        await asyncio.to_thread(_stage, target / "blobs", {h: files.resolve(context.project_id, p) for h, p in blobs.items()})
        limits = {"memory_bytes": s.research_memory_bytes, "rootfs_entries": s.research_rootfs_max_entries, "rootfs_bytes": s.research_rootfs_max_bytes,
                  "trace_events": s.research_trace_events}  # fmt: skip
        request: dict[str, Any] = {"kind": kind, "binary": {"blob": artifact.sha256, "guest_path": guest, "name": artifact.name}, "limits": limits}
        if kind == "emulate":
            request.update({"rootfs": manifest, "args": config.get("args") or [], "env": config.get("env") or {}, "stdin_b64": config.get("stdin_b64") or "",
                            "timeout_s": config.get("timeout_s"), "strace": config.get("strace", True), "gdb": config.get("gdb")})  # fmt: skip
        else:
            request.update({k: config.get(k) for k in ("find", "avoid", "start", "stdin_bytes", "argv1_bytes", "printable", "max_active", "max_steps", "timeout_s")})
        return request

    async def _wait(self, context: JobContext, run_id: str, kind: str, config: dict[str, Any]) -> dict[str, Any]:
        s = self.settings
        timeout = float(config.get("timeout_s") or 30) + 180  # room for building the root filesystem and parsing
        deadline = time.monotonic() + timeout
        offset = 0
        stale_since = None
        while True:
            result = await asyncio.to_thread(self.spool.result, run_id, s.research_max_result_bytes)
            events, offset = await asyncio.to_thread(self.spool.events, run_id, offset)
            for e in events:
                if e.get("message"):
                    context.log(str(e["message"])[:500])
                if isinstance(e.get("progress"), (int, float)):
                    context.report(float(e["progress"]))
            if result is not None:
                return result
            async with self.runner.sessions() as session:
                row = await session.get(ResearchRunRow, run_id)
                cancelled = row is not None and row.status == "cancelled"
            if cancelled:
                await asyncio.to_thread(self.spool.cancel, run_id)
            if time.monotonic() > deadline:
                await asyncio.to_thread(self.spool.cancel, run_id)
                raise JobFailed(f"the research worker did not answer within {int(timeout)} s")
            if not self.status()["online"]:
                stale_since = stale_since or time.monotonic()
                if time.monotonic() - stale_since > s.research_heartbeat_max_age_s:
                    raise JobFailed("the research worker stopped responding")
            else:
                stale_since = None
            await asyncio.sleep(POLL_S)

    async def _store(self, context: JobContext, artifact: ArtifactRow, run_id: str, kind: str, result: dict[str, Any]) -> str:
        status = str(result.get("status") or "failed")
        if status not in ("complete", "failed", "refused", "cancelled"):
            status = "failed"
        error = str(result.get("error"))[:2000] if result.get("error") else None
        worker = result.pop("worker", None)
        worker = clean(worker) if isinstance(worker, dict) else {}
        path = self.runner.files.project_dir(context.project_id) / "research" / f"{run_id}.json"
        data = json.dumps(clean(result), separators=(",", ":"), default=str).encode()
        await asyncio.to_thread(_write, path, data)
        summary = summarize(kind, result)
        findings = []
        if kind == "emulate" and status == "complete" and isinstance(result.get("trace"), dict):
            findings = syscalls.behaviour_findings(result["trace"], binary=artifact.path, run_id=run_id)
        async with self.runner.sessions() as session:
            row = await session.get(ResearchRunRow, run_id)
            if row is not None:
                row.status, row.error, row.ended_at = status, error, now_ms()
                row.summary, row.worker = clean(summary), {k: worker.get(k) for k in ("id", "version", "isolation", "tools")}
                row.result_path = str(path.relative_to(self.runner.files.project_dir(context.project_id)))
            if kind == "emulate" and status == "complete":
                await session.execute(delete(FindingRow).where(FindingRow.artifact_id == artifact.id, FindingRow.source == FINDING_SOURCE))
                now = now_ms()
                if findings:
                    await session.execute(insert(FindingRow), [clean({"project_id": context.project_id, "artifact_id": artifact.id, "source": FINDING_SOURCE,
                                                                      "result_id": None, "created_at": now, **f}) for f in findings])  # fmt: skip
            await session.commit()
        if status != "complete":
            raise JobFailed(error or status)
        return describe(kind, summary)

    async def _fail(self, run_id: str, status: str, error: str) -> None:
        async with self.runner.sessions() as session:
            row = await session.get(ResearchRunRow, run_id)
            if row is not None and row.status not in ("complete",):
                row.status, row.error, row.ended_at = status, error, now_ms()
                await session.commit()

    def _cleanup(self, run_id: str) -> None:
        self.spool.withdraw(run_id)
        self.spool.cleanup(run_id)
        shutil.rmtree(self.spool.root / "inputs" / run_id, ignore_errors=True)

    def load_result(self, project_id: str, run: ResearchRunRow) -> dict[str, Any] | None:
        if not run.result_path:
            return None
        try:
            path = self.runner.files.resolve(project_id, run.result_path)
            return json.loads(path.read_bytes())
        except (OSError, ValueError):
            return None


def _task(context: JobContext) -> str:
    return str(context.params.get("run_id"))


def _stage(target: Path, blobs: dict[str, Path]) -> None:
    """Copies each distinct blob once into the task's input directory, named by its SHA-256."""
    target.mkdir(parents=True, exist_ok=True)
    for digest, source in blobs.items():
        dest = target / digest
        if dest.exists():
            continue
        tmp = target / f".{digest}.part"
        shutil.copyfile(source, tmp)
        os.chmod(tmp, 0o444)
        os.replace(tmp, dest)


def _write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".part")
    tmp.write_bytes(data)
    os.replace(tmp, path)


def _int(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def summarize(kind: str, result: dict[str, Any]) -> dict[str, Any]:
    """The small part of a result kept on the run row for lists."""
    if kind == "symbolic":
        found = result.get("found") if isinstance(result.get("found"), list) else []
        first = found[0] if found and isinstance(found[0], dict) else {}
        return {"reached": bool(result.get("reached")), "stop_reason": str(result.get("stop_reason") or "")[:40], "steps": _int(result.get("steps")),
                "seconds": result.get("seconds"), "stdin_text": str(first.get("stdin_text") or "")[:200] or None, "arch": result.get("arch"),
                "angr": result.get("angr")}  # fmt: skip
    trace = result.get("trace") if isinstance(result.get("trace"), dict) else {}
    gdb = result.get("gdb") if isinstance(result.get("gdb"), dict) else None
    counts = trace.get("counts") if isinstance(trace.get("counts"), dict) else {}
    return {
        "target": str(result.get("target") or "")[:32] or None,
        "exit_code": _int(result.get("exit_code")),
        "signal": result.get("signal"),
        "timed_out": bool(result.get("timed_out")),
        "seconds": result.get("seconds"),
        "syscalls": _int(trace.get("total")) or 0,
        "top_syscalls": dict(list(counts.items())[:8]),
        "listening": sorted({_int(i.get("port")) for i in trace.get("listening") or [] if isinstance(i, dict) and _int(i.get("port")) is not None}),
        "execs": len(trace.get("execs") or []),
        "missing_files": len(trace.get("missing_files") or []),
        "gdb_stops": len(gdb.get("stops") or []) if gdb else None,
        "stdout_bytes": _int(result.get("stdout_bytes")),
        "confinement": result.get("confinement"),
        "qemu": result.get("qemu"),
    }


def describe(kind: str, summary: dict[str, Any]) -> str:
    if kind == "symbolic":
        if summary.get("reached"):
            return f"angr reached the target in {summary.get('steps')} steps"
        return f"angr did not reach the target ({summary.get('stop_reason')})"
    how = "stopped at the time limit" if summary.get("timed_out") else f"exited with code {summary.get('exit_code')}"
    extra = f", {summary['gdb_stops']} GDB stops" if summary.get("gdb_stops") is not None else ""
    return f"qemu-{summary.get('target')} {how}: {summary.get('syscalls', 0):,} system calls{extra}"
