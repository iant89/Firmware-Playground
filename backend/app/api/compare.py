"""Phase 6 endpoints: comparisons of two firmware projects and on-demand file pair diffs (spec section 23)."""

from __future__ import annotations

import asyncio
from typing import Annotated, Any

from fastapi import APIRouter, HTTPException, Query, Request, Response, status
from sqlalchemy import or_, select

from app.api.routes import Session, require_project
from app.compare import ENGINE_VERSION
from app.compare.schemas import ComparisonCreate, ComparisonOut, ComparisonRun, ComparisonSide, ComparisonStarted, Page, PairOut, PairRequest
from app.db.models import ArtifactRow, ComparisonRow, JobRow, ProjectRow
from app.ids import new_id, now_ms
from app.jobs.compare import ComparisonBusy, ComparisonService, pair_id
from app.jobs.runner import DISCOVERY_TOOL, HASH_TOOL
from app.jobs.serialize import job_out

router = APIRouter(prefix="/api")

MAX_PAGE = 1000
FILE_STATUSES = ("added", "removed", "modified", "moved", "metadata", "unchanged")
FUNCTION_STATUSES = ("modified", "added", "removed", "unchanged")
REGION_PREVIEW = 2000


def service(request: Request) -> ComparisonService:
    return request.app.state.compare


async def require_comparison(session: Session, comparison_id: str) -> ComparisonRow:
    row = await session.get(ComparisonRow, comparison_id)
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"comparison {comparison_id} not found")
    return row


async def _side(session: Session, project_id: str) -> ComparisonSide:
    project = await session.get(ProjectRow, project_id)
    firmware = await session.get(ArtifactRow, project.firmware_artifact_id) if project and project.firmware_artifact_id else None
    return ComparisonSide(
        project_id=project_id,
        project=project.name if project else None,
        firmware_id=firmware.id if firmware else None,
        firmware=firmware.name if firmware else None,
        firmware_sha256=firmware.sha256 if firmware else None,
    )


async def _stale(session: Session, row: ComparisonRow) -> bool:
    """True when discovery or an analysis finished in either project after the comparison ran."""
    if row.status != "complete" or row.ended_at is None:
        return False
    newer = (
        await session.scalars(
            select(JobRow.id)
            .where(
                JobRow.project_id.in_((row.base_project_id, row.target_project_id)),
                JobRow.status == "complete",
                JobRow.ended_at > row.ended_at,
                or_(JobRow.tool.in_((HASH_TOOL, DISCOVERY_TOOL)), JobRow.tool.like("analyze-%")),
            )
            .limit(1)
        )
    ).first()
    return newer is not None


async def comparison_out(session: Session, row: ComparisonRow) -> ComparisonOut:
    return ComparisonOut(
        id=row.id,
        name=row.name,
        base=await _side(session, row.base_project_id),
        target=await _side(session, row.target_project_id),
        status=row.status,
        job_id=row.job_id,
        engine_version=row.engine_version,
        config=row.config or {},
        inputs_digest=row.inputs_digest,
        cached=row.cached,
        summary=row.summary or {},
        error=row.error,
        created_at=row.created_at,
        started_at=row.started_at,
        ended_at=row.ended_at,
        stale=await _stale(session, row),
    )


async def load_result(request: Request, row: ComparisonRow) -> dict[str, Any]:
    if row.status != "complete" or not row.result_key:
        raise HTTPException(status.HTTP_409_CONFLICT, "the comparison has not finished")
    result = await asyncio.to_thread(service(request).cache.get, row.result_key)
    if result is None:
        raise HTTPException(status.HTTP_409_CONFLICT, "the stored result is missing; run the comparison again")
    return result


def _page(items: list[dict[str, Any]], offset: int, limit: int, counts: dict[str, Any] | None = None) -> Page:
    return Page(total=len(items), offset=offset, items=items[offset : offset + limit], counts=counts or {})


def _statuses(value: str | None, allowed: tuple[str, ...]) -> set[str] | None:
    if not value:
        return None
    wanted = {s.strip() for s in value.split(",") if s.strip()}
    bad = wanted - set(allowed)
    if bad:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, f"unknown status: {', '.join(sorted(bad))}")
    return wanted


# --- Comparisons -----------------------------------------------------------------------------------------


@router.get("/comparisons", response_model=list[ComparisonOut])
async def list_comparisons(session: Session, project_id: str | None = None) -> list[ComparisonOut]:
    query = select(ComparisonRow).order_by(ComparisonRow.created_at.desc())
    if project_id:
        query = query.where(or_(ComparisonRow.base_project_id == project_id, ComparisonRow.target_project_id == project_id))
    rows = (await session.scalars(query.limit(200))).all()
    return [await comparison_out(session, r) for r in rows]


@router.post("/comparisons", status_code=status.HTTP_202_ACCEPTED, response_model=ComparisonStarted)
async def create_comparison(body: ComparisonCreate, request: Request, session: Session) -> ComparisonStarted:
    if body.base_project_id == body.target_project_id:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "choose two different projects")
    base = await require_project(session, body.base_project_id)
    target = await require_project(session, body.target_project_id)
    for p in (base, target):
        if not p.firmware_artifact_id:
            raise HTTPException(status.HTTP_409_CONFLICT, f"{p.name} has no firmware image")
    row = ComparisonRow(
        id=new_id("cmp_"),
        name=(body.name or f"{base.name} → {target.name}").strip()[:200] or f"{base.name} → {target.name}",
        base_project_id=base.id,
        target_project_id=target.id,
        status="queued",
        engine_version=ENGINE_VERSION,
        created_at=now_ms(),
    )
    session.add(row)
    await session.commit()
    job = await service(request).start(row.id)
    await session.refresh(row)
    return ComparisonStarted(comparison=await comparison_out(session, row), job=job_out(job))


@router.get("/comparisons/{comparison_id}", response_model=ComparisonOut)
async def get_comparison(comparison_id: str, session: Session) -> ComparisonOut:
    return await comparison_out(session, await require_comparison(session, comparison_id))


@router.post("/comparisons/{comparison_id}/run", status_code=status.HTTP_202_ACCEPTED, response_model=ComparisonStarted)
async def rerun_comparison(comparison_id: str, body: ComparisonRun, request: Request, session: Session) -> ComparisonStarted:
    row = await require_comparison(session, comparison_id)
    try:
        job = await service(request).start(row.id, force=body.force, claim=True)
    except ComparisonBusy as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    await session.refresh(row)
    return ComparisonStarted(comparison=await comparison_out(session, row), job=job_out(job))


@router.delete("/comparisons/{comparison_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_comparison(comparison_id: str, session: Session) -> Response:
    row = await require_comparison(session, comparison_id)
    await session.delete(row)
    await session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# --- Result views ----------------------------------------------------------------------------------------


@router.get("/comparisons/{comparison_id}/overview")
async def comparison_overview(comparison_id: str, request: Request, session: Session) -> dict[str, Any]:
    """Everything but the long lists: summary, hashes, layout, image diff summary, notes and per-section counts."""
    row = await require_comparison(session, comparison_id)
    r = await load_result(request, row)
    fs = r.get("filesystem") or {}
    strings = {k: v for k, v in (r.get("strings") or {}).items() if k not in ("added", "removed")}
    findings = {k: v for k, v in (r.get("findings") or {}).items() if k not in ("new", "resolved")}
    return {
        "summary": r.get("summary"),
        "base": r.get("base"),
        "target": r.get("target"),
        "engine_version": r.get("engine_version"),
        "config": r.get("config"),
        "inputs": r.get("inputs"),
        "firmware": r.get("firmware"),
        "filesystem": {"counts": fs.get("counts"), "files": fs.get("files"), "by_type": fs.get("by_type")},
        "functions": {k: v for k, v in (r.get("functions") or {}).items() if k != "binaries"},
        "strings": strings,
        "findings": findings,
        "counts": {"config": len(r.get("config") or []), "elf": len(r.get("elf") or []), "web": len(r.get("web") or [])},
        "notes": r.get("notes") or [],
    }


@router.get("/comparisons/{comparison_id}/files", response_model=Page)
async def comparison_files(
    comparison_id: str,
    request: Request,
    session: Session,
    status_filter: Annotated[str | None, Query(alias="status")] = None,
    q: str | None = None,
    file_type: Annotated[str | None, Query(alias="type")] = None,
    include_directories: bool = True,
    offset: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=MAX_PAGE)] = 200,
) -> Page:
    """The filesystem diff. Without a status filter, unchanged entries are left out."""
    row = await require_comparison(session, comparison_id)
    r = await load_result(request, row)
    wanted = _statuses(status_filter, FILE_STATUSES) or set(FILE_STATUSES) - {"unchanged"}
    needle = (q or "").lower()
    pairs = row.pairs or {}
    items = []
    for e in (r.get("filesystem") or {}).get("entries") or []:
        if e["status"] not in wanted:
            continue
        if not include_directories and e["kind"] == "directory":
            continue
        if file_type and file_type not in (e.get("type_a"), e.get("type_b")):
            continue
        if needle and needle not in e["path"].lower() and needle not in (e.get("container") or "").lower() and needle not in (e.get("from_path") or "").lower():
            continue
        if e.get("a_id") and e.get("b_id"):
            p = pairs.get(pair_id(e["a_id"], e["b_id"]))
            e = {**e, "pair": {k: p.get(k) for k in ("status", "functions_key", "binary_key", "counts", "error")} if p else None}
        items.append(e)
    return _page(items, offset, limit, (r.get("filesystem") or {}).get("counts"))


@router.get("/comparisons/{comparison_id}/regions", response_model=Page)
async def comparison_regions(
    comparison_id: str,
    request: Request,
    session: Session,
    changed_only: bool = True,
    offset: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=MAX_PAGE * 20)] = 2000,
) -> Page:
    """Byte regions of the two firmware images (binary diff)."""
    row = await require_comparison(session, comparison_id)
    r = await load_result(request, row)
    key = (((r.get("firmware") or {}).get("binary")) or {}).get("binary_key")
    diff = await asyncio.to_thread(service(request).cache.get, key) if key else None
    if not diff:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no binary diff of the images")
    items = [_region(x) for x in diff.get("regions") or [] if not changed_only or x[0] != "equal"]
    return _page(items, offset, limit, {**(diff.get("stats") or {}), "size_a": diff.get("size_a"), "size_b": diff.get("size_b"), "truncated": diff.get("truncated")})


def _region(x: list[Any]) -> dict[str, Any]:
    return {"op": x[0], "a_offset": x[1], "a_size": x[2], "b_offset": x[3], "b_size": x[4]}


@router.get("/comparisons/{comparison_id}/functions")
async def comparison_functions(comparison_id: str, request: Request, session: Session) -> dict[str, Any]:
    """Modified executables and their function diff counts (automatic ones, and pairs diffed on demand)."""
    row = await require_comparison(session, comparison_id)
    r = await load_result(request, row)
    binaries = list((r.get("functions") or {}).get("binaries") or [])
    seen = {pair_id(b["a_id"], b["b_id"]) for b in binaries}
    for pid, info in (row.pairs or {}).items():
        if pid in seen or not info.get("functions_key") and not info.get("counts"):
            continue
        a_id, _, b_id = pid.partition(":")
        artifact = await session.get(ArtifactRow, b_id)
        binaries.append({"path": artifact.path if artifact else b_id, "container": "", "a_id": a_id, "b_id": b_id, "on_demand": True,
                         **{k: info.get(k) for k in ("status", "provider", "functions_key", "counts", "error")}})  # fmt: skip
    for b in binaries:
        b.pop("functions_key", None)
        b.pop("binary_key", None)
    return {**{k: v for k, v in (r.get("functions") or {}).items() if k != "binaries"}, "binaries": binaries}


@router.get("/comparisons/{comparison_id}/functions/diff", response_model=Page)
async def function_diff(
    comparison_id: str,
    request: Request,
    session: Session,
    a: str,
    b: str,
    status_filter: Annotated[str | None, Query(alias="status")] = None,
    q: str | None = None,
    offset: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=MAX_PAGE)] = 200,
) -> Page:
    row = await require_comparison(session, comparison_id)
    info = (row.pairs or {}).get(pair_id(a, b)) or {}
    key = info.get("functions_key")
    if not key:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "these two files have no function diff; compare them first")
    diff = await asyncio.to_thread(service(request).cache.get, key)
    if diff is None:
        raise HTTPException(status.HTTP_409_CONFLICT, "the stored function diff is missing; compare the files again")
    wanted = _statuses(status_filter, FUNCTION_STATUSES) or set(FUNCTION_STATUSES)
    needle = (q or "").lower()
    items = []
    for f in diff.get("functions") or []:
        if f["status"] not in wanted:
            continue
        if needle and not any(needle in ((side or {}).get("name") or "").lower() for side in (f.get("a"), f.get("b"))):
            continue
        items.append(f)
    counts = {**(diff.get("counts") or {}), "notes": diff.get("notes") or [], "arch": diff.get("arch"), "provider": info.get("provider")}
    return _page(items, offset, limit, counts)


@router.get("/comparisons/{comparison_id}/strings", response_model=Page)
async def comparison_strings(
    comparison_id: str,
    request: Request,
    session: Session,
    change: Annotated[str, Query(pattern="^(added|removed)$")] = "added",
    q: str | None = None,
    category: str | None = None,
    offset: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=MAX_PAGE)] = 200,
) -> Page:
    row = await require_comparison(session, comparison_id)
    r = await load_result(request, row)
    strings = r.get("strings") or {}
    needle = (q or "").lower()
    items = [s for s in strings.get(change) or [] if (not needle or needle in s["value"].lower()) and (not category or category in s["categories"])]
    return _page(items, offset, limit, {k: strings.get(k) for k in ("added_count", "removed_count", "truncated", "available", "reason")})


@router.get("/comparisons/{comparison_id}/analysis")
async def comparison_analysis(comparison_id: str, request: Request, session: Session) -> dict[str, Any]:
    """Configuration, executable and web endpoint changes."""
    row = await require_comparison(session, comparison_id)
    r = await load_result(request, row)
    return {"config": r.get("config") or [], "elf": r.get("elf") or [], "web": r.get("web") or []}


@router.get("/comparisons/{comparison_id}/findings", response_model=Page)
async def comparison_findings(
    comparison_id: str,
    request: Request,
    session: Session,
    change: Annotated[str, Query(pattern="^(new|resolved)$")] = "new",
    severity: str | None = None,
    offset: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=MAX_PAGE)] = 200,
) -> Page:
    row = await require_comparison(session, comparison_id)
    r = await load_result(request, row)
    findings = r.get("findings") or {}
    wanted = {s.strip().upper() for s in severity.split(",")} if severity else None
    items = [f for f in findings.get(change) or [] if not wanted or f["severity"] in wanted]
    counts = {k: v for k, v in findings.items() if k not in ("new", "resolved")}
    return _page(items, offset, limit, counts)


# --- File pairs on demand -----------------------------------------------------------------------------------


@router.post("/comparisons/{comparison_id}/pairs", status_code=status.HTTP_202_ACCEPTED, response_model=PairOut)
async def compare_pair(comparison_id: str, body: PairRequest, request: Request, session: Session) -> PairOut:
    row = await require_comparison(session, comparison_id)
    a = await session.get(ArtifactRow, body.a_id)
    b = await session.get(ArtifactRow, body.b_id)
    if a is None or a.project_id != row.base_project_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"artifact {body.a_id} is not in the base project")
    if b is None or b.project_id != row.target_project_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"artifact {body.b_id} is not in the target project")
    if not a.storage_path or not b.storage_path:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "both artifacts need content to compare")
    pid = pair_id(a.id, b.id)
    existing = (row.pairs or {}).get(pid) or {}
    if existing.get("status") in ("queued", "running"):
        return await _pair_out(request, row, a.id, b.id, existing)
    if not body.force and existing.get("status") == "complete" and existing.get("binary_key"):
        return await _pair_out(request, row, a.id, b.id, existing)
    job = await service(request).start_pair(row.id, a.id, b.id, force=body.force)
    return PairOut(a_id=a.id, b_id=b.id, status="queued", job_id=job.id)


@router.get("/comparisons/{comparison_id}/pairs/{a_id}/{b_id}", response_model=PairOut)
async def get_pair(comparison_id: str, a_id: str, b_id: str, request: Request, session: Session) -> PairOut:
    row = await require_comparison(session, comparison_id)
    info = (row.pairs or {}).get(pair_id(a_id, b_id))
    if not info:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "these two files have not been compared")
    return await _pair_out(request, row, a_id, b_id, info)


async def _pair_out(request: Request, row: ComparisonRow, a_id: str, b_id: str, info: dict[str, Any]) -> PairOut:
    cache = service(request).cache
    binary = None
    if info.get("binary_key"):
        diff = await asyncio.to_thread(cache.get, info["binary_key"])
        if diff:
            regions = [_region(x) for x in diff.get("regions") or [] if x[0] != "equal"]
            binary = {
                "size_a": diff.get("size_a"),
                "size_b": diff.get("size_b"),
                "identical": diff.get("identical"),
                "stats": diff.get("stats"),
                "chunking": diff.get("chunking"),
                "regions": regions[:REGION_PREVIEW],
                "regions_total": len(regions),
                "truncated": diff.get("truncated") or len(regions) > REGION_PREVIEW,
                "text": diff.get("text"),
            }
    functions = None
    if info.get("functions_key"):
        diff = await asyncio.to_thread(cache.get, info["functions_key"])
        if diff:
            functions = {"counts": diff.get("counts"), "notes": diff.get("notes") or [], "arch": diff.get("arch")}
    return PairOut(
        a_id=a_id,
        b_id=b_id,
        status=str(info.get("status") or "unknown"),
        job_id=info.get("job_id"),
        error=info.get("error"),
        provider=info.get("provider"),
        binary=binary,
        functions=functions,
    )
