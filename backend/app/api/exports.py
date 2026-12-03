"""Phase 9 endpoints: reports (spec section 43) and exports (section 44)."""

from __future__ import annotations

import asyncio
import json
import shutil
import tempfile
from pathlib import Path
from typing import Annotated, Any

from fastapi import APIRouter, HTTPException, Query, Request, Response, status
from fastapi.responses import FileResponse
from pydantic import BaseModel
from sqlalchemy import select

from app import __version__
from app.analysis.sandbox import AnalysisLimits, Task, run_tasks
from app.api.code import _load
from app.api.discovery import require_artifact
from app.api.routes import Session, require_project
from app.db.models import AnalysisResultRow, ArtifactRow, FindingRow, JobRow
from app.exports.code import decompiled_source
from app.jobs.exports import EXPORT_KINDS, EXPORT_TOOL, row_dict, safe_filename
from app.jobs.serialize import artifact_out, job_out
from app.reports.build import SECTIONS, build_report
from app.reports.render import FORMATS, render
from app.schemas import JobOut

router = APIRouter(prefix="/api")

DISASSEMBLY_LIMITS = AnalysisLimits(memory_bytes=1 << 30, cpu_seconds_per_task=300, task_wall_seconds=300, max_result_bytes=64 << 20, max_output_file_bytes=72 << 20)
NO_SNIFF = {"X-Content-Type-Options": "nosniff"}


def attachment(filename: str) -> dict[str, str]:
    return {"Content-Disposition": f'attachment; filename="{filename}"', **NO_SNIFF}


class ExportRequest(BaseModel):
    kind: str
    artifact_id: str | None = None


class ExportOut(BaseModel):
    job: JobOut
    kind: str
    artifact_id: str
    artifact_path: str | None
    size: int | None
    available: bool


def tools_list(request: Request) -> list[dict[str, Any]]:
    from app.tools.registry import discover_tools

    return [t.__dict__ for t in discover_tools(request.app.state.discovery.binwalk, request.app.state.analysis.ghidra)]


# --- Reports ------------------------------------------------------------------------------------------


@router.get("/projects/{project_id}/report")
async def project_report(
    project_id: str,
    request: Request,
    session: Session,
    format: Annotated[str, Query(pattern="^(json|markdown|html|pdf)$")] = "html",  # noqa: A002
    sections: Annotated[str | None, Query(max_length=400)] = None,
    download: bool = True,
) -> Response:
    """The project report in one of four formats. `sections` is a comma-separated subset of the report sections."""
    project = await require_project(session, project_id)
    wanted = None
    if sections:
        wanted = {s.strip() for s in sections.split(",") if s.strip()}
        unknown = wanted - set(SECTIONS)
        if unknown:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, f"unknown sections: {', '.join(sorted(unknown))}")
    report = await build_report(session, request.app.state.analysis.cache, project_id, tools=tools_list(request), sections=wanted)
    data = await asyncio.to_thread(render, report, format)
    media, ext = FORMATS[format]
    headers = dict(NO_SNIFF)
    if download or format != "html":
        headers.update(attachment(f"{safe_filename(project.name, 'firmware')}-report.{ext}"))
    if format == "html":
        # The report has no scripts; this keeps it that way even when opened from the API.
        headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'self'"
    return Response(content=data, media_type=media, headers=headers)


# --- Single artifacts ---------------------------------------------------------------------------------


@router.get("/projects/{project_id}/artifacts/{artifact_id}/download")
async def download_artifact(project_id: str, artifact_id: str, request: Request, session: Session) -> Response:
    """The whole stored file, as an attachment. Metadata comes in headers; the analysis export has the rest."""
    await require_project(session, project_id)
    row = await require_artifact(session, project_id, artifact_id)
    if row.storage_path is None:
        raise HTTPException(status.HTTP_409_CONFLICT, f"{row.kind} artifacts have no content; export it as an archive")
    try:
        path = request.app.state.files.resolve(project_id, row.storage_path)
    except ValueError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "content not found") from exc
    if not path.is_file():
        raise HTTPException(status.HTTP_404_NOT_FOUND, "content not found")
    headers = {**attachment(safe_filename(row.name, "artifact.bin")), "X-Artifact-Id": row.id, "X-Artifact-Type": row.file_type or "", "Cache-Control": "private"}
    if row.sha256:
        headers["X-Artifact-SHA256"] = row.sha256
    return FileResponse(path, media_type="application/octet-stream", headers=headers)


@router.get("/projects/{project_id}/artifacts/{artifact_id}/export/analysis")
async def export_analysis(project_id: str, artifact_id: str, request: Request, session: Session) -> Response:
    """Every analysis result of one artifact (the stored bodies with their provenance), its findings and its metadata."""
    await require_project(session, project_id)
    row = await require_artifact(session, project_id, artifact_id)
    results = (await session.scalars(select(AnalysisResultRow).where(AnalysisResultRow.artifact_id == row.id).order_by(AnalysisResultRow.analyzer))).all()
    findings = (await session.scalars(select(FindingRow).where(FindingRow.artifact_id == row.id).order_by(FindingRow.id))).all()
    cache = request.app.state.analysis.cache
    out_results = []
    for r in results:
        body = await asyncio.to_thread(cache.get, r.cache_key) if r.status == "complete" else None
        out_results.append({**row_dict(r), "result": body})
    doc = {
        "format": "firmware-playground-analysis",
        "format_version": 1,
        "generator": f"Firmware Playground {__version__}",
        "artifact": artifact_out(row).model_dump(),
        "results": out_results,
        "findings": [row_dict(f) for f in findings],
    }
    data = await asyncio.to_thread(lambda: json.dumps(doc, indent=1, ensure_ascii=False, default=str).encode())
    return Response(content=data, media_type="application/json", headers=attachment(f"{safe_filename(row.name, 'artifact')}.analysis.json"))


@router.get("/projects/{project_id}/artifacts/{artifact_id}/export/decompiled")
async def export_decompiled(project_id: str, artifact_id: str, request: Request, session: Session) -> Response:
    """Ghidra's decompiled C for every decompiled function of this artifact, as one source file."""
    await require_project(session, project_id)
    row = await require_artifact(session, project_id, artifact_id)
    loaded = await _load(request, session, artifact_id, "ghidra")
    header = [f"Decompiled by {loaded.index.data.get('ghidra') or 'Ghidra'} via Firmware Playground {__version__}", f"Source: {row.path} (SHA-256 {row.sha256})",
              "Decompiler output is an approximation of the original code."]  # fmt: skip
    text = await asyncio.to_thread(decompiled_source, loaded.index.data, header=header)
    return Response(content=text.encode(), media_type="text/x-c; charset=utf-8", headers=attachment(f"{safe_filename(row.name, 'artifact')}.decompiled.c"))


@router.get("/projects/{project_id}/artifacts/{artifact_id}/export/disassembly")
async def export_disassembly(
    project_id: str,
    artifact_id: str,
    request: Request,
    session: Session,
    source: Annotated[str, Query(pattern="^(auto|disassembly|ghidra)$")] = "auto",
) -> Response:
    """A text listing of every function the code analysis found, decoded again from the file in the sandbox."""
    await require_project(session, project_id)
    row = await require_artifact(session, project_id, artifact_id)
    if row.storage_path is None:
        raise HTTPException(status.HTTP_409_CONFLICT, "this artifact has no content")
    loaded = await _load(request, session, artifact_id, source)
    data = loaded.index.data
    regions = data.get("regions") or []
    if not regions and loaded.source == "ghidra":
        try:
            regions = (await _load(request, session, artifact_id, "disassembly")).index.data.get("regions") or []
        except HTTPException:
            pass
    files = request.app.state.files
    path = files.resolve(project_id, row.storage_path)
    work = Path(tempfile.mkdtemp(prefix="export-", dir=files.project_dir(project_id)))
    try:
        manifest = {
            "file": str(path),
            "arch": data.get("arch"),
            "regions": regions,
            "functions": [{k: f.get(k) for k in ("address", "end", "name", "kind", "size", "thumb", "blocks")} for f in data.get("functions") or []],
            "header": [f"Disassembly of {row.path} (SHA-256 {row.sha256})", f"Functions from {loaded.source}; Firmware Playground {__version__}"],
        }
        mpath = work / "manifest.json"
        await asyncio.to_thread(mpath.write_text, json.dumps(manifest), "utf-8")
        outcomes = await asyncio.to_thread(run_tasks, [Task("d", "disassembly-export", mpath, {})], work / "run", DISASSEMBLY_LIMITS)
        outcome = outcomes.get("d")
        if outcome is None or not outcome.ok or outcome.output is None:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, f"could not disassemble: {outcome.error if outcome else 'no result'}")
        result = json.loads(await asyncio.to_thread(outcome.output.read_text, "utf-8"))
    finally:
        await asyncio.to_thread(shutil.rmtree, work, True)
    return Response(content=result["text"].encode(), media_type="text/plain; charset=utf-8", headers=attachment(f"{safe_filename(row.name, 'artifact')}.s"))


# --- Archive exports ------------------------------------------------------------------------------------


@router.post("/projects/{project_id}/exports", status_code=status.HTTP_202_ACCEPTED, response_model=JobOut)
async def start_export(project_id: str, body: ExportRequest, request: Request, session: Session) -> JobOut:
    """Queues an archive export: `tree` (an artifact and everything under it), `binaries` (every executable and
    library) or `project` (the whole project). Download it from the export list when the job completes."""
    project = await require_project(session, project_id)
    if body.kind not in EXPORT_KINDS:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, f"kind is one of {', '.join(EXPORT_KINDS)}")
    if body.kind == "tree":
        if not body.artifact_id:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "a tree export needs artifact_id")
        artifact = await require_artifact(session, project_id, body.artifact_id)
    else:
        if project.firmware_artifact_id is None:
            raise HTTPException(status.HTTP_409_CONFLICT, "upload firmware first")
        artifact = await require_artifact(session, project_id, project.firmware_artifact_id)
    job = await request.app.state.runner.enqueue(project_id, artifact.id, EXPORT_TOOL, {"kind": body.kind})
    return job_out(job)


@router.get("/projects/{project_id}/exports", response_model=list[ExportOut])
async def list_exports(project_id: str, request: Request, session: Session) -> list[ExportOut]:
    await require_project(session, project_id)
    jobs = (await session.scalars(select(JobRow).where(JobRow.project_id == project_id, JobRow.tool == EXPORT_TOOL).order_by(JobRow.created_at.desc()).limit(50))).all()
    service = request.app.state.exports
    out = []
    for j in jobs:
        path = service.archive_path(project_id, j.id)
        size = path.stat().st_size if j.status == "complete" and path.is_file() else None
        artifact = await session.get(ArtifactRow, j.artifact_id)
        out.append(ExportOut(job=job_out(j), kind=str((j.params or {}).get("kind")), artifact_id=j.artifact_id, artifact_path=artifact.path if artifact else None, size=size, available=size is not None))
    return out


@router.get("/projects/{project_id}/exports/{job_id}/download")
async def download_export(project_id: str, job_id: str, request: Request, session: Session) -> Response:
    project = await require_project(session, project_id)
    job = await session.get(JobRow, job_id)
    if job is None or job.project_id != project_id or job.tool != EXPORT_TOOL:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"export {job_id} not found")
    if job.status != "complete":
        raise HTTPException(status.HTTP_409_CONFLICT, f"the export is {job.status}")
    path = request.app.state.exports.archive_path(project_id, job_id)
    if not path.is_file():
        raise HTTPException(status.HTTP_410_GONE, "this export was removed; newer exports replace older ones")
    kind = (job.params or {}).get("kind") or "export"
    name = f"{safe_filename(project.name, 'firmware')}-{kind}-{job_id[-8:]}.tar.gz"
    return FileResponse(path, media_type="application/gzip", headers=attachment(name))
