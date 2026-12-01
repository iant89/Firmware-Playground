"""Phase 7 endpoints: research worker status, emulation and symbolic execution runs, syscall traces."""

from __future__ import annotations

import base64
import re
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_session
from app.api.routes import require_project
from app.db.models import ArtifactRow, ResearchRunRow
from app.research.service import NotReady, ResearchService

router = APIRouter(prefix="/api")
Session = Annotated[AsyncSession, Depends(get_session)]

ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
SYMBOL = re.compile(r"^[A-Za-z_.$@][\w.$@]{0,254}$")
NUMBER = re.compile(r"^(0x[0-9a-fA-F]{1,16}|\d{1,20})$")
RUNNABLE_TYPES = ("ELF",)
MAX_STDIN = 64 << 10


def _address(value: int | str) -> int:
    if isinstance(value, bool):
        raise ValueError("address must be a number")
    if isinstance(value, int):
        number = value
    elif isinstance(value, str) and NUMBER.match(value.strip()):
        number = int(value.strip(), 0)
    else:
        raise ValueError("address must be a number such as 0x401000")
    if not 0 <= number < 1 << 64:
        raise ValueError("address out of range")
    return number


class GdbIn(BaseModel):
    breakpoints: list[str] = Field(default_factory=list, max_length=32)
    max_stops: int = Field(10, ge=1, le=100)
    stack_words: int = Field(16, ge=0, le=64)

    @field_validator("breakpoints")
    @classmethod
    def _breakpoints(cls, values: list[str]) -> list[str]:
        out = []
        for v in values:
            v = v.strip()
            if not (NUMBER.match(v) or SYMBOL.match(v)):
                raise ValueError(f"breakpoint {v[:40]!r} must be an address (0x...) or a symbol name")
            out.append(v)
        return out


class EmulateIn(BaseModel):
    args: list[Annotated[str, Field(max_length=4096)]] = Field(default_factory=list, max_length=64)
    env: dict[str, Annotated[str, Field(max_length=4096)]] = Field(default_factory=dict, max_length=64)
    stdin: str = Field("", max_length=MAX_STDIN, description="Text sent to the program's standard input.")
    stdin_hex: str | None = Field(None, max_length=MAX_STDIN * 2, description="Bytes for standard input, as hex. Overrides stdin.")
    timeout_s: int | None = Field(None, ge=1)
    strace: bool = True
    gdb: GdbIn | None = None
    use_rootfs: bool = True
    rootfs_artifact_id: str | None = Field(None, max_length=32)

    @field_validator("env")
    @classmethod
    def _env(cls, values: dict[str, str]) -> dict[str, str]:
        for key, value in values.items():
            if not ENV_NAME.match(key):
                raise ValueError(f"environment variable name {key[:40]!r} is not valid")
            if key.upper().startswith("QEMU_"):
                raise ValueError("QEMU_* variables configure the emulator itself and are not allowed")
            if "\0" in value:
                raise ValueError("environment values cannot contain NUL bytes")
        return values

    @field_validator("args")
    @classmethod
    def _args(cls, values: list[str]) -> list[str]:
        if any("\0" in v for v in values):
            raise ValueError("arguments cannot contain NUL bytes")
        return values


class SymbolicIn(BaseModel):
    find: int | str
    avoid: list[int | str] = Field(default_factory=list, max_length=64)
    start: int | str | None = None
    stdin_bytes: int = Field(64, ge=0, le=4096)
    argv1_bytes: int = Field(0, ge=0, le=256)
    printable: bool = False
    timeout_s: int | None = Field(None, ge=5)
    max_active: int = Field(64, ge=1, le=1024)
    max_steps: int = Field(5000, ge=1, le=1_000_000)


class RunOut(BaseModel):
    id: str
    project_id: str
    artifact_id: str
    artifact_path: str | None = None
    rootfs_artifact_id: str | None
    job_id: str | None
    kind: str
    status: str
    title: str
    config: dict[str, Any]
    summary: dict[str, Any]
    worker: dict[str, Any]
    error: str | None
    created_at: int
    started_at: int | None
    ended_at: int | None


class RunsPageOut(BaseModel):
    total: int
    items: list[RunOut]


def run_out(row: ResearchRunRow, path: str | None = None) -> RunOut:
    return RunOut(
        id=row.id, project_id=row.project_id, artifact_id=row.artifact_id, artifact_path=path, rootfs_artifact_id=row.rootfs_artifact_id,
        job_id=row.job_id, kind=row.kind, status=row.status, title=row.title, config=row.config or {}, summary=row.summary or {},
        worker=row.worker or {}, error=row.error, created_at=row.created_at, started_at=row.started_at, ended_at=row.ended_at,
    )  # fmt: skip


def service(request: Request) -> ResearchService:
    return request.app.state.research


async def _artifact(session: AsyncSession, project_id: str, artifact_id: str) -> ArtifactRow:
    await require_project(session, project_id)
    row = await session.get(ArtifactRow, artifact_id)
    if row is None or row.project_id != project_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"artifact {artifact_id} not found")
    return row


async def _run(session: AsyncSession, project_id: str, run_id: str) -> ResearchRunRow:
    await require_project(session, project_id)
    row = await session.get(ResearchRunRow, run_id)
    if row is None or row.project_id != project_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"run {run_id} not found")
    return row


def _runnable(artifact: ArtifactRow) -> None:
    if artifact.file_type not in RUNNABLE_TYPES or not artifact.storage_path:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "only ELF executables can be emulated or explored")


@router.get("/research/status")
async def research_status(request: Request) -> dict[str, Any]:
    """The research worker's heartbeat: isolation checks, installed tools, and which run kinds can start."""
    return service(request).status()


@router.get("/projects/{project_id}/artifacts/{artifact_id}/research/context")
async def research_context(project_id: str, artifact_id: str, request: Request, session: Session) -> dict[str, Any]:
    artifact = await _artifact(session, project_id, artifact_id)
    ctx = await service(request).context_for(project_id, artifact)
    return {**ctx, "runnable": artifact.file_type in RUNNABLE_TYPES and bool(artifact.storage_path), "status": service(request).status()}


@router.post("/projects/{project_id}/artifacts/{artifact_id}/research/emulate", status_code=status.HTTP_202_ACCEPTED, response_model=RunOut)
async def start_emulation(project_id: str, artifact_id: str, body: EmulateIn, request: Request, session: Session) -> RunOut:
    """Runs the binary under QEMU user mode in the research worker, with syscall tracing and optional GDB breakpoints."""
    artifact = await _artifact(session, project_id, artifact_id)
    _runnable(artifact)
    settings = request.app.state.settings
    timeout = body.timeout_s or settings.research_emulate_timeout_s
    if timeout > settings.research_emulate_max_timeout_s:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, f"timeout_s must be at most {settings.research_emulate_max_timeout_s}")
    if body.stdin_hex is not None:
        try:
            stdin = bytes.fromhex(body.stdin_hex)
        except ValueError:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "stdin_hex is not valid hex") from None
    else:
        stdin = body.stdin.encode()
    rootfs_id = None
    if body.use_rootfs:
        if body.rootfs_artifact_id:
            root = await _artifact(session, project_id, body.rootfs_artifact_id)
            if root.file_type != "FILESYSTEM":
                raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "the root filesystem must be an extracted filesystem artifact")
            rootfs_id = root.id
        else:
            rootfs_id = ((await service(request).context_for(project_id, artifact))["rootfs"] or {}).get("id")
    config = {
        "args": body.args, "env": body.env, "stdin_b64": base64.b64encode(stdin).decode(), "stdin_bytes": len(stdin), "timeout_s": timeout,
        "strace": body.strace, "gdb": body.gdb.model_dump() if body.gdb else None,
    }  # fmt: skip
    title = " ".join([artifact.path, *body.args])
    try:
        run = await service(request).queue(project_id, artifact, "emulate", config, rootfs_id=rootfs_id, title=title)
    except NotReady as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    return run_out(run, artifact.path)


@router.post("/projects/{project_id}/artifacts/{artifact_id}/research/symbolic", status_code=status.HTTP_202_ACCEPTED, response_model=RunOut)
async def start_symbolic(project_id: str, artifact_id: str, body: SymbolicIn, request: Request, session: Session) -> RunOut:
    """Symbolic execution with angr toward an address, with stdin (and optionally argv[1]) symbolic."""
    artifact = await _artifact(session, project_id, artifact_id)
    _runnable(artifact)
    settings = request.app.state.settings
    timeout = body.timeout_s or settings.research_symbolic_timeout_s
    if timeout > settings.research_symbolic_max_timeout_s:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, f"timeout_s must be at most {settings.research_symbolic_max_timeout_s}")
    try:
        find = _address(body.find)
        avoid = [_address(a) for a in body.avoid]
        start = _address(body.start) if body.start not in (None, "") else None
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc
    config = {"find": find, "avoid": avoid, "start": start, "stdin_bytes": body.stdin_bytes, "argv1_bytes": body.argv1_bytes,
              "printable": body.printable, "timeout_s": timeout, "max_active": body.max_active, "max_steps": body.max_steps}  # fmt: skip
    title = f"{artifact.path}: reach 0x{find:x}" + (f" from 0x{start:x}" if start is not None else "")
    try:
        run = await service(request).queue(project_id, artifact, "symbolic", config, rootfs_id=None, title=title)
    except NotReady as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    return run_out(run, artifact.path)


@router.get("/projects/{project_id}/research/runs", response_model=RunsPageOut)
async def list_runs(
    project_id: str,
    session: Session,
    artifact_id: Annotated[str | None, Query(max_length=32)] = None,
    kind: Annotated[str | None, Query(pattern="^(emulate|symbolic)$")] = None,
    offset: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=500)] = 50,
) -> RunsPageOut:
    await require_project(session, project_id)
    filters = [ResearchRunRow.project_id == project_id]
    if artifact_id:
        filters.append(ResearchRunRow.artifact_id == artifact_id)
    if kind:
        filters.append(ResearchRunRow.kind == kind)
    total = await session.scalar(select(func.count()).select_from(ResearchRunRow).where(*filters)) or 0
    rows = (
        await session.execute(
            select(ResearchRunRow, ArtifactRow.path).join(ArtifactRow, ArtifactRow.id == ResearchRunRow.artifact_id)
            .where(*filters).order_by(ResearchRunRow.created_at.desc(), ResearchRunRow.id).offset(offset).limit(limit)
        )
    ).all()  # fmt: skip
    return RunsPageOut(total=total, items=[run_out(r, p) for r, p in rows])


@router.get("/projects/{project_id}/research/runs/{run_id}")
async def get_run(project_id: str, run_id: str, request: Request, session: Session) -> dict[str, Any]:
    """A run with its result. The syscall events are left out; page through them with /syscalls."""
    run = await _run(session, project_id, run_id)
    artifact = await session.get(ArtifactRow, run.artifact_id)
    result = service(request).load_result(project_id, run)
    if result and isinstance(result.get("trace"), dict):
        trace = dict(result["trace"])
        trace.pop("events", None)
        result = {**result, "trace": trace}
    return {"run": run_out(run, artifact.path if artifact else None).model_dump(), "result": result}


@router.get("/projects/{project_id}/research/runs/{run_id}/syscalls")
async def run_syscalls(
    project_id: str,
    run_id: str,
    request: Request,
    session: Session,
    name: Annotated[list[str] | None, Query()] = None,
    q: Annotated[str | None, Query(max_length=200)] = None,
    failed: bool = False,
    offset: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=1000)] = 200,
) -> dict[str, Any]:
    """Syscall events of an emulation run, filtered by name, text and failure."""
    run = await _run(session, project_id, run_id)
    result = service(request).load_result(project_id, run) or {}
    trace = result.get("trace") if isinstance(result.get("trace"), dict) else {}
    events = [e for e in trace.get("events") or [] if isinstance(e, dict)]
    if name:
        wanted = set(name)
        events = [e for e in events if e.get("name") in wanted]
    if failed:
        events = [e for e in events if e.get("errno") is not None or e.get("kind") == "signal"]
    if q and q.strip():
        needle = q.strip().lower()
        events = [e for e in events if needle in str(e.get("args", "")).lower() or needle in str(e.get("name", "")).lower()]
    return {"total": len(events), "recorded": len(trace.get("events") or []), "all": trace.get("total", 0), "truncated": bool(trace.get("truncated")),
            "offset": offset, "items": events[offset : offset + limit]}  # fmt: skip


@router.post("/projects/{project_id}/research/runs/{run_id}/cancel", status_code=status.HTTP_202_ACCEPTED, response_model=RunOut)
async def cancel_run(project_id: str, run_id: str, request: Request, session: Session) -> RunOut:
    run = await _run(session, project_id, run_id)
    if run.status not in ("queued", "running"):
        raise HTTPException(status.HTTP_409_CONFLICT, f"the run is {run.status}")
    await service(request).cancel(run)
    await session.refresh(run)
    return run_out(run)
