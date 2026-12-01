"""Phase 3 endpoints: analyzers, analysis results, strings, hex search, boundaries and annotations."""

from __future__ import annotations

import asyncio
import os
import re
from typing import Annotated, Any

from fastapi import APIRouter, HTTPException, Query, Request, status
from sqlalchemy import select

from app.analysis import registry
from app.analysis.cache import AnalysisCache
from app.api.discovery import require_artifact
from app.api.routes import Session, require_project
from app.db.models import AnalysisResultRow, AnnotationRow, ArtifactRow
from app.ids import new_id, now_ms
from app.jobs.discovery import clean
from app.jobs.runner import ANALYZE_ARTIFACT_TOOL, GHIDRA_TOOL
from app.jobs.serialize import job_out
from app.schemas import (
    AnalysisDetailOut,
    AnalysisRequest,
    AnalysisResultOut,
    AnalyzerConfigFieldOut,
    AnalyzerOut,
    AnnotationIn,
    AnnotationOut,
    AnnotationPatch,
    ArtifactAnalysisOut,
    ArtifactRef,
    BoundaryOut,
    JobOut,
    ProjectAnalysisRow,
    SearchOut,
    StringOut,
    StringsPageOut,
)

router = APIRouter(prefix="/api")

SEARCH_CHUNK = 4 << 20
MAX_SEARCH_MATCHES = 1000
MAX_PATTERN = 256
MAX_ANNOTATIONS = 5000
MAX_BOUNDARIES = 2000
# Parts of a large result that are only served through their own paged endpoint.
HEAVY_KEYS = {
    "strings": ("strings",),
    # Code results are browsed through /code/* (app/api/code.py).
    "disassembly": ("functions", "symbols", "imports", "labels", "xrefs", "strings"),
    "ghidra": ("functions", "symbols", "imports", "labels", "xrefs", "strings", "decompiled"),
    # Search reads the configuration values from the index; the viewer only needs the records.
    "config-analyzer": ("values",),
}


def analyzer_out(a: registry.Analyzer) -> AnalyzerOut:
    return AnalyzerOut(
        name=a.name,
        title=a.title,
        version=a.version,
        description=a.description,
        supports=sorted(a.supports) if a.supports is not None else None,
        produces=list(a.produces),
        tool_version=a.tool_version(),
        available=a.available(),
        automatic=a.auto,
        config=[
            AnalyzerConfigFieldOut(
                name=f.name, kind=f.kind, default=f.default, minimum=f.minimum, maximum=f.maximum, choices=list(f.choices), description=f.description
            )
            for f in a.config
        ],
    )


def result_out(row: AnalysisResultRow) -> AnalysisResultOut:
    out = AnalysisResultOut.model_validate(row)
    analyzer = registry.ANALYZERS.get(row.analyzer)
    # Spec section 50: a result from another analyzer or tool version may be stale.
    out.stale = analyzer is None or analyzer.version != row.analyzer_version or analyzer.tool_version()[:255] != row.tool_version
    return out


def _cache(request: Request) -> AnalysisCache:
    return request.app.state.analysis.cache


async def _result(session: Session, artifact_id: str, analyzer: str) -> AnalysisResultRow | None:
    return (
        await session.scalars(select(AnalysisResultRow).where(AnalysisResultRow.artifact_id == artifact_id, AnalysisResultRow.analyzer == analyzer))
    ).first()


@router.get("/analyzers", response_model=list[AnalyzerOut])
async def list_analyzers() -> list[AnalyzerOut]:
    """Every analyzer with its capabilities (spec section 53): what it supports, what it produces, its versions."""
    return [analyzer_out(a) for a in registry.visible()]


@router.get("/projects/{project_id}/artifacts/{artifact_id}/analysis", response_model=ArtifactAnalysisOut)
async def artifact_analysis(project_id: str, artifact_id: str, session: Session) -> ArtifactAnalysisOut:
    """Analyzers that can process this artifact, and the results it already has."""
    await require_project(session, project_id)
    row = await require_artifact(session, project_id, artifact_id)
    has_content = row.storage_path is not None and row.sha256 is not None
    results = (await session.scalars(select(AnalysisResultRow).where(AnalysisResultRow.artifact_id == row.id).order_by(AnalysisResultRow.analyzer))).all()
    file_type = row.file_type or ("DIRECTORY" if row.kind == "directory" else None)
    return ArtifactAnalysisOut(
        applicable=[analyzer_out(a) for a in registry.applicable(file_type, has_content)],
        results=[result_out(r) for r in results],
    )


@router.post(
    "/projects/{project_id}/artifacts/{artifact_id}/analysis",
    status_code=status.HTTP_202_ACCEPTED,
    response_model=JobOut,
)
async def start_analysis(project_id: str, artifact_id: str, body: AnalysisRequest, request: Request, session: Session) -> JobOut:
    """Runs the named analyzers on one artifact (spec section 55). Cached results are reused unless `force` is set."""
    await require_project(session, project_id)
    row = await require_artifact(session, project_id, artifact_id)
    names = list(dict.fromkeys(body.analyzers))
    manifest = all(n in registry.ANALYZERS and registry.ANALYZERS[n].input == "manifest" for n in names) and bool(names)
    has_content = row.storage_path is not None and row.sha256 is not None
    if not has_content and not manifest:
        raise HTTPException(status.HTTP_409_CONFLICT, f"{row.kind} artifacts have no content to analyze")
    file_type = row.file_type or ("DIRECTORY" if row.kind == "directory" else None)
    for name in names:
        try:
            analyzer = registry.get(name)
            analyzer.clean_config(body.config.get(name))
        except ValueError as exc:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc
        if not analyzer.can_process(file_type, has_content):
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, f"{analyzer.title} does not support {row.file_type or 'this'} artifacts")
        if analyzer.hidden:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, f"unknown analyzer {name!r}")
        if not analyzer.available():
            problem = request.app.state.analysis.ghidra.problem if analyzer.runner == "ghidra" else None
            raise HTTPException(status.HTTP_409_CONFLICT, problem or f"{analyzer.title} needs {', '.join(analyzer.missing())}")
    unknown = set(body.config) - set(names)
    if unknown:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, f"configuration given for analyzers not requested: {', '.join(sorted(unknown))}")
    # Ghidra runs in its own lane (a dedicated worker), so it gets its own job.
    ghidra = [n for n in names if registry.get(n).runner == "ghidra"]
    others = [n for n in names if n not in ghidra]
    runner = request.app.state.runner
    jobs = []
    for tool, group in ((ANALYZE_ARTIFACT_TOOL, others), (GHIDRA_TOOL, ghidra)):
        if group:
            params = {"analyzers": group, "config": {k: v for k, v in body.config.items() if k in group}, "force": body.force}
            jobs.append(await runner.enqueue(project_id, row.id, tool, params))
    return job_out(jobs[0])


@router.get("/projects/{project_id}/artifacts/{artifact_id}/analysis/{analyzer}", response_model=AnalysisDetailOut)
async def get_analysis(project_id: str, artifact_id: str, analyzer: str, request: Request, session: Session) -> AnalysisDetailOut:
    """The latest result of one analyzer on one artifact. Large lists (strings) are paged by their own endpoint."""
    await require_project(session, project_id)
    await require_artifact(session, project_id, artifact_id)
    row = await _result(session, artifact_id, analyzer)
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"no {analyzer} result for this artifact")
    data = None
    if row.status == "complete":
        data = await asyncio.to_thread(_cache(request).get, row.cache_key)
        if data is not None:
            heavy = HEAVY_KEYS.get(analyzer, ())
            if heavy:
                data = {k: v for k, v in data.items() if k not in heavy}
    return AnalysisDetailOut(result=result_out(row), data=data)


@router.get("/projects/{project_id}/analysis", response_model=list[ProjectAnalysisRow])
async def project_analysis(
    project_id: str,
    session: Session,
    analyzer: Annotated[str, Query(max_length=64)] = "elf-analyzer",
    limit: Annotated[int, Query(ge=1, le=5000)] = 2000,
) -> list[ProjectAnalysisRow]:
    """Results of one analyzer across the project, for overview tables (for example every ELF binary)."""
    await require_project(session, project_id)
    rows = (
        await session.execute(
            select(AnalysisResultRow, ArtifactRow)
            .join(ArtifactRow, ArtifactRow.id == AnalysisResultRow.artifact_id)
            .where(AnalysisResultRow.project_id == project_id, AnalysisResultRow.analyzer == analyzer)
            .order_by(ArtifactRow.path, ArtifactRow.id)
            .limit(limit)
        )
    ).all()
    return [
        ProjectAnalysisRow(
            artifact=ArtifactRef(id=a.id, name=a.name, kind=a.kind, path=a.path), file_type=a.file_type, size=a.size, result=result_out(r)
        )
        for r, a in rows
    ]


@router.get("/projects/{project_id}/artifacts/{artifact_id}/strings", response_model=StringsPageOut)
async def list_strings(
    project_id: str,
    artifact_id: str,
    request: Request,
    session: Session,
    q: Annotated[str | None, Query(max_length=200)] = None,
    category: Annotated[str | None, Query(max_length=32)] = None,
    encoding: Annotated[str | None, Query(max_length=16)] = None,
    section: Annotated[str | None, Query(max_length=64)] = None,
    offset: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=1000)] = 200,
) -> StringsPageOut:
    """Strings from the latest strings result, filtered and paged. `q` is a case-insensitive substring."""
    await require_project(session, project_id)
    await require_artifact(session, project_id, artifact_id)
    row = await _result(session, artifact_id, "strings")
    if row is None or row.status != "complete":
        raise HTTPException(status.HTTP_404_NOT_FOUND, "run the strings analyzer on this artifact first")
    data = await asyncio.to_thread(_cache(request).get, row.cache_key)
    if data is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "the cached strings result is missing; run the analyzer again")

    def page() -> tuple[int, list[dict[str, Any]]]:
        needle = q.lower() if q else None
        matched = 0
        items = []
        for s in data.get("strings", []):
            if category and category not in s.get("categories", ()):
                continue
            if encoding and s.get("encoding") != encoding:
                continue
            if section and s.get("section") != section:
                continue
            if needle and needle not in s.get("value", "").lower():
                continue
            if matched >= offset and len(items) < limit:
                items.append(s)
            matched += 1
        return matched, items

    matched, items = await asyncio.to_thread(page)
    return StringsPageOut(
        total=data.get("total", 0),
        stored=data.get("stored", 0),
        truncated=bool(data.get("truncated")),
        matched=matched,
        offset=offset,
        items=[StringOut(**clean(s)) for s in items],
        counts=data.get("counts", {}),
        encodings=data.get("encodings", {}),
        category_labels=data.get("category_labels", {}),
        min_length=data.get("min_length", 4),
    )


def parse_pattern(pattern: str, mode: str) -> bytes:
    if mode == "hex":
        text = re.sub(r"[\s,:]|0x", "", pattern, flags=re.I)
        if not text or len(text) % 2 or not re.fullmatch(r"[0-9a-fA-F]+", text):
            raise ValueError("hex patterns are pairs of hex digits, for example 27 05 19 56")
        data = bytes.fromhex(text)
    elif mode in ("text", "text-i"):
        data = pattern.encode("utf-8")
    elif mode == "utf16":
        data = pattern.encode("utf-16le")
    else:
        raise ValueError("mode is one of hex, text, text-i, utf16")
    if not data or len(data) > MAX_PATTERN:
        raise ValueError(f"pattern must be 1 to {MAX_PATTERN} bytes")
    return data


def search_file(path: os.PathLike[str] | str, needle: bytes, *, ignore_case: bool, start: int, limit: int) -> tuple[list[int], bool, int | None]:
    """Offsets of `needle` from `start`, at most `limit`. Chunks overlap so matches across chunk edges are found once."""
    regex = re.compile(re.escape(needle), re.I) if ignore_case else None
    matches: list[int] = []
    overlap = len(needle) - 1
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        size = os.fstat(fd).st_size
        pos = start
        while pos < size:
            chunk = os.pread(fd, SEARCH_CHUNK + overlap, pos)
            if not chunk:
                break
            found = [m.start() for m in regex.finditer(chunk)] if regex else _find_all(chunk, needle)
            for idx in found:
                if idx >= SEARCH_CHUNK and pos + SEARCH_CHUNK < size:
                    continue  # starts in the overlap; the next chunk reports it
                matches.append(pos + idx)
                if len(matches) >= limit:
                    nxt = pos + idx + 1
                    return matches, nxt < size, nxt if nxt < size else None
            pos += SEARCH_CHUNK
    finally:
        os.close(fd)
    return matches, False, None


def _find_all(chunk: bytes, needle: bytes) -> list[int]:
    out = []
    i = chunk.find(needle)
    while i >= 0:
        out.append(i)
        i = chunk.find(needle, i + 1)
    return out


@router.get("/projects/{project_id}/artifacts/{artifact_id}/search", response_model=SearchOut)
async def search_bytes(
    project_id: str,
    artifact_id: str,
    request: Request,
    session: Session,
    pattern: Annotated[str, Query(min_length=1, max_length=1024)],
    mode: Annotated[str, Query(pattern="^(hex|text|text-i|utf16)$")] = "hex",
    start: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=MAX_SEARCH_MATCHES)] = 200,
) -> SearchOut:
    """Hex viewer search: byte patterns (hex), text, case-insensitive text, or UTF-16LE text."""
    await require_project(session, project_id)
    row = await require_artifact(session, project_id, artifact_id)
    if row.storage_path is None:
        raise HTTPException(status.HTTP_409_CONFLICT, f"{row.kind} artifacts have no content")
    try:
        needle = parse_pattern(pattern, mode)
        path = request.app.state.files.resolve(project_id, row.storage_path)
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc
    try:
        matches, truncated, nxt = await asyncio.to_thread(search_file, path, needle, ignore_case=mode == "text-i", start=start, limit=limit)
    except FileNotFoundError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "content not found") from exc
    return SearchOut(pattern_hex=needle.hex(" "), matches=matches, truncated=truncated, next_start=nxt)


@router.get("/projects/{project_id}/artifacts/{artifact_id}/boundaries", response_model=list[BoundaryOut])
async def boundaries(project_id: str, artifact_id: str, request: Request, session: Session) -> list[BoundaryOut]:
    """Byte ranges to outline in the hex viewer: firmware layout, carved child artifacts and ELF sections."""
    await require_project(session, project_id)
    row = await require_artifact(session, project_id, artifact_id)
    out: list[BoundaryOut] = []
    layout = (row.details or {}).get("layout") or {}
    for region in layout.get("regions", [])[:MAX_BOUNDARIES]:
        if region.get("kind") == "unknown":
            continue
        label = region.get("label") or region.get("description") or region.get("kind", "region")
        out.append(BoundaryOut(offset=int(region["offset"]), size=int(region["size"]), label=str(label)[:120], kind=str(region.get("kind")), source="layout"))
    children = (
        await session.scalars(
            select(ArtifactRow)
            .where(ArtifactRow.parent_id == row.id, ArtifactRow.offset.is_not(None), ArtifactRow.source_size.is_not(None))
            .order_by(ArtifactRow.offset)
            .limit(MAX_BOUNDARIES)
        )
    ).all()
    for child in children:
        out.append(
            BoundaryOut(offset=child.offset or 0, size=child.source_size or 0, label=child.name[:120], kind=child.file_type or child.kind, source="artifact", artifact_id=child.id)
        )
    elf = await _result(session, row.id, "elf-analyzer")
    if elf is not None and elf.status == "complete":
        data = await asyncio.to_thread(_cache(request).get, elf.cache_key) or {}
        for section in (data.get("sections") or [])[:MAX_BOUNDARIES]:
            if section.get("type") == "NOBITS" or not section.get("size") or not section.get("name"):
                continue
            out.append(BoundaryOut(offset=int(section["offset"]), size=int(section["size"]), label=str(section["name"])[:120], kind="section", source="elf"))
    out.sort(key=lambda b: (b.offset, -b.size))
    return out[: MAX_BOUNDARIES * 2]


# --- Annotations -----------------------------------------------------------------------


@router.get("/projects/{project_id}/artifacts/{artifact_id}/annotations", response_model=list[AnnotationOut])
async def list_annotations(project_id: str, artifact_id: str, session: Session) -> list[AnnotationOut]:
    await require_project(session, project_id)
    await require_artifact(session, project_id, artifact_id)
    rows = (
        await session.scalars(
            select(AnnotationRow).where(AnnotationRow.artifact_id == artifact_id).order_by(AnnotationRow.offset, AnnotationRow.created_at).limit(MAX_ANNOTATIONS)
        )
    ).all()
    return [AnnotationOut.model_validate(r) for r in rows]


@router.post("/projects/{project_id}/artifacts/{artifact_id}/annotations", response_model=AnnotationOut, status_code=status.HTTP_201_CREATED)
async def create_annotation(project_id: str, artifact_id: str, body: AnnotationIn, session: Session) -> AnnotationOut:
    """Bookmarks and annotations are notes about the bytes. The artifact itself is never changed."""
    await require_project(session, project_id)
    row = await require_artifact(session, project_id, artifact_id)
    if row.size is not None and body.offset >= max(row.size, 1):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "offset is past the end of the artifact")
    now = now_ms()
    note = AnnotationRow(
        id=new_id("ann_"),
        project_id=project_id,
        artifact_id=artifact_id,
        kind=body.kind,
        offset=body.offset,
        length=min(body.length, max((row.size or body.offset + body.length) - body.offset, 1)),
        label=clean(body.label.strip()) or "Bookmark",
        note=clean(body.note),
        color=body.color,
        created_at=now,
        updated_at=now,
    )
    session.add(note)
    await session.commit()
    return AnnotationOut.model_validate(note)


async def _annotation(session: Session, project_id: str, annotation_id: str) -> AnnotationRow:
    note = await session.get(AnnotationRow, annotation_id)
    if note is None or note.project_id != project_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"annotation {annotation_id} not found")
    return note


@router.patch("/projects/{project_id}/annotations/{annotation_id}", response_model=AnnotationOut)
async def update_annotation(project_id: str, annotation_id: str, body: AnnotationPatch, session: Session) -> AnnotationOut:
    await require_project(session, project_id)
    note = await _annotation(session, project_id, annotation_id)
    if body.label is not None:
        note.label = clean(body.label.strip()) or note.label
    if body.note is not None:
        note.note = clean(body.note)
    if body.color is not None:
        note.color = body.color
    if body.length is not None:
        note.length = body.length
    note.updated_at = now_ms()
    await session.commit()
    return AnnotationOut.model_validate(note)


@router.delete("/projects/{project_id}/annotations/{annotation_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_annotation(project_id: str, annotation_id: str, session: Session) -> None:
    await require_project(session, project_id)
    note = await _annotation(session, project_id, annotation_id)
    await session.delete(note)
    await session.commit()

