"""Phase 2 endpoints: discovery jobs, the artifact tree, provenance, relationships, signatures, tools."""

from __future__ import annotations

import asyncio
import os
from typing import Annotated

from fastapi import APIRouter, HTTPException, Query, Request, Response, status
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased

from app.api.routes import Session, require_project
from app.db.models import ArtifactRelationshipRow, ArtifactRow, ExtractionRow, SignatureHitRow
from app.jobs.discovery import active_discovery
from app.jobs.runner import DISCOVERY_TOOL
from app.jobs.serialize import artifact_out, job_out
from app.schemas import (
    ArtifactDetailOut,
    ArtifactOut,
    ArtifactRef,
    DiscoveryRequest,
    ExtractionOut,
    JobOut,
    RelationshipOut,
    SignatureHitOut,
    ToolOut,
)
from app.tools.registry import discover_tools

router = APIRouter(prefix="/api")

MAX_CONTENT_BYTES = 1 << 20
MAX_RELATIONSHIPS = 200
MAX_ANCESTORS = 64
CONTAINER_TYPES = ("FILESYSTEM", "ARCHIVE")


def _ref(row: ArtifactRow) -> ArtifactRef:
    return ArtifactRef(id=row.id, name=row.name, kind=row.kind, path=row.path)


async def require_artifact(session: AsyncSession, project_id: str, artifact_id: str) -> ArtifactRow:
    row = await session.get(ArtifactRow, artifact_id)
    if row is None or row.project_id != project_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"artifact {artifact_id} not found")
    return row


async def _child_counts(session: AsyncSession, ids: list[str]) -> dict[str, int]:
    if not ids:
        return {}
    rows = await session.execute(
        select(ArtifactRow.parent_id, func.count()).where(ArtifactRow.parent_id.in_(ids)).group_by(ArtifactRow.parent_id)
    )
    return {parent: count for parent, count in rows.all()}


@router.post(
    "/projects/{project_id}/discovery",
    status_code=status.HTTP_202_ACCEPTED,
    response_model=JobOut,
)
async def start_discovery(project_id: str, request: Request, session: Session, body: DiscoveryRequest | None = None) -> JobOut:
    """Queues (or re-runs) firmware discovery. Earlier discovery results are replaced."""
    project = await require_project(session, project_id)
    if project.firmware_artifact_id is None:
        raise HTTPException(status.HTTP_409_CONFLICT, "upload firmware before running discovery")
    firmware = await session.get(ArtifactRow, project.firmware_artifact_id)
    if firmware is None or firmware.sha256 is None:
        raise HTTPException(status.HTTP_409_CONFLICT, "the firmware is still being hashed")
    if await active_discovery(session, project_id):
        raise HTTPException(status.HTTP_409_CONFLICT, "discovery is already queued or running for this project")
    settings = request.app.state.settings
    depth = body.max_depth if body and body.max_depth is not None else settings.discovery_max_depth
    job = await request.app.state.runner.enqueue(project_id, firmware.id, DISCOVERY_TOOL, {"max_depth": depth, "trigger": "manual"})
    return job_out(job)


@router.get("/projects/{project_id}/artifacts/{artifact_id}", response_model=ArtifactDetailOut)
async def get_artifact(project_id: str, artifact_id: str, session: Session) -> ArtifactDetailOut:
    """One artifact with its ancestors, the extraction that produced it, and its relationships."""
    await require_project(session, project_id)
    row = await require_artifact(session, project_id, artifact_id)
    counts = await _child_counts(session, [row.id])

    ancestors: list[ArtifactRef] = []
    parent_id = row.parent_id
    while parent_id and len(ancestors) < MAX_ANCESTORS:
        parent = await session.get(ArtifactRow, parent_id)
        if parent is None:
            break
        ancestors.insert(0, _ref(parent))
        parent_id = parent.parent_id

    extraction = await session.get(ExtractionRow, row.extraction_id) if row.extraction_id else None

    source, target = aliased(ArtifactRow), aliased(ArtifactRow)
    edges = (
        await session.execute(
            select(ArtifactRelationshipRow, source, target)
            .join(source, ArtifactRelationshipRow.source_id == source.id)
            .join(target, ArtifactRelationshipRow.target_id == target.id)
            .where(or_(ArtifactRelationshipRow.source_id == row.id, ArtifactRelationshipRow.target_id == row.id))
            .order_by(ArtifactRelationshipRow.id)
            .limit(MAX_RELATIONSHIPS + 1)
        )
    ).all()
    relationships = [
        RelationshipOut(id=edge.id, kind=edge.kind, source=_ref(src), target=_ref(dst), details=edge.details or {})
        for edge, src, dst in edges[:MAX_RELATIONSHIPS]
    ]
    return ArtifactDetailOut(
        artifact=artifact_out(row, counts.get(row.id, 0)),
        ancestors=ancestors,
        extraction=ExtractionOut.model_validate(extraction) if extraction else None,
        relationships=relationships,
        relationships_truncated=len(edges) > MAX_RELATIONSHIPS,
    )


@router.get("/projects/{project_id}/artifacts/{artifact_id}/children", response_model=list[ArtifactOut])
async def list_children(
    project_id: str,
    artifact_id: str,
    session: Session,
    limit: Annotated[int, Query(ge=1, le=5000)] = 2000,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[ArtifactOut]:
    """Direct children, directories first, then by name. Each carries its own child count for lazy trees."""
    await require_project(session, project_id)
    await require_artifact(session, project_id, artifact_id)
    is_dir = (ArtifactRow.kind == "directory").desc()
    rows = (
        await session.scalars(
            select(ArtifactRow).where(ArtifactRow.parent_id == artifact_id).order_by(is_dir, ArtifactRow.name, ArtifactRow.id).offset(offset).limit(limit)
        )
    ).all()
    counts = await _child_counts(session, [r.id for r in rows])
    return [artifact_out(r, counts.get(r.id, 0)) for r in rows]


@router.get("/projects/{project_id}/artifacts/{artifact_id}/content")
async def get_content(
    project_id: str,
    artifact_id: str,
    request: Request,
    session: Session,
    offset: Annotated[int, Query(ge=0)] = 0,
    length: Annotated[int, Query(ge=1, le=MAX_CONTENT_BYTES)] = 64 * 1024,
) -> Response:
    """Raw bytes of a stored artifact, for previews and the hex view. At most 1 MiB per request.

    Served as an attachment with `nosniff`, so a browser never renders firmware content as a page.
    """
    await require_project(session, project_id)
    row = await require_artifact(session, project_id, artifact_id)
    if row.storage_path is None:
        raise HTTPException(status.HTTP_409_CONFLICT, f"{row.kind} artifacts have no content")
    try:
        path = request.app.state.files.resolve(project_id, row.storage_path)
    except ValueError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "content not found") from exc

    def read() -> tuple[bytes, int]:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            return os.pread(fd, length, offset), os.fstat(fd).st_size
        finally:
            os.close(fd)

    try:
        data, total = await asyncio.to_thread(read)
    except FileNotFoundError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "content not found") from exc
    return Response(
        content=data,
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": "attachment",
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "private, max-age=3600",
            "X-Total-Size": str(total),
            "X-Range-Offset": str(offset),
        },
    )


@router.get("/projects/{project_id}/filesystem", response_model=list[ArtifactOut])
async def list_filesystems(project_id: str, session: Session) -> list[ArtifactOut]:
    """Extracted filesystems and archives: the roots of the filesystem explorer."""
    await require_project(session, project_id)
    child = aliased(ArtifactRow)
    rows = (
        await session.scalars(
            select(ArtifactRow)
            .where(
                ArtifactRow.project_id == project_id,
                ArtifactRow.file_type.in_(CONTAINER_TYPES),
                select(child.id).where(child.parent_id == ArtifactRow.id).exists(),
            )
            .order_by(ArtifactRow.depth, ArtifactRow.created_at, ArtifactRow.id)
            .limit(500)
        )
    ).all()
    counts = await _child_counts(session, [r.id for r in rows])
    return [artifact_out(r, counts.get(r.id, 0)) for r in rows]


@router.get("/projects/{project_id}/extractions", response_model=list[ExtractionOut])
async def list_extractions(
    project_id: str,
    session: Session,
    parent_artifact_id: Annotated[str | None, Query(max_length=32)] = None,
    limit: Annotated[int, Query(ge=1, le=5000)] = 1000,
) -> list[ExtractionOut]:
    """Extraction provenance records (spec section 11), oldest first."""
    await require_project(session, project_id)
    query = select(ExtractionRow).where(ExtractionRow.project_id == project_id)
    if parent_artifact_id:
        query = query.where(ExtractionRow.parent_artifact_id == parent_artifact_id)
    rows = (await session.scalars(query.order_by(ExtractionRow.started_at, ExtractionRow.id).limit(limit))).all()
    return [ExtractionOut.model_validate(r) for r in rows]


@router.get("/projects/{project_id}/relationships", response_model=list[RelationshipOut])
async def list_relationships(
    project_id: str,
    session: Session,
    artifact_id: Annotated[str | None, Query(max_length=32)] = None,
    kind: Annotated[str | None, Query(max_length=32)] = None,
    limit: Annotated[int, Query(ge=1, le=5000)] = 1000,
) -> list[RelationshipOut]:
    await require_project(session, project_id)
    source, target = aliased(ArtifactRow), aliased(ArtifactRow)
    query = (
        select(ArtifactRelationshipRow, source, target)
        .join(source, ArtifactRelationshipRow.source_id == source.id)
        .join(target, ArtifactRelationshipRow.target_id == target.id)
        .where(ArtifactRelationshipRow.project_id == project_id)
    )
    if artifact_id:
        query = query.where(or_(ArtifactRelationshipRow.source_id == artifact_id, ArtifactRelationshipRow.target_id == artifact_id))
    if kind:
        query = query.where(ArtifactRelationshipRow.kind == kind.upper())
    rows = (await session.execute(query.order_by(ArtifactRelationshipRow.id).limit(limit))).all()
    return [RelationshipOut(id=e.id, kind=e.kind, source=_ref(s), target=_ref(t), details=e.details or {}) for e, s, t in rows]


@router.get("/projects/{project_id}/signatures", response_model=list[SignatureHitOut])
async def list_signature_hits(
    project_id: str,
    session: Session,
    artifact_id: Annotated[str | None, Query(max_length=32)] = None,
    limit: Annotated[int, Query(ge=1, le=5000)] = 2000,
) -> list[SignatureHitOut]:
    """Signature hits by offset. Without `artifact_id`, hits in the firmware image itself."""
    project = await require_project(session, project_id)
    target = artifact_id or project.firmware_artifact_id
    if target is None:
        return []
    rows = (
        await session.scalars(
            select(SignatureHitRow)
            .where(SignatureHitRow.project_id == project_id, SignatureHitRow.artifact_id == target)
            .order_by(SignatureHitRow.offset, SignatureHitRow.id)
            .limit(limit)
        )
    ).all()
    return [SignatureHitOut.model_validate(r) for r in rows]


@router.get("/tools", response_model=list[ToolOut])
async def list_tools(request: Request) -> list[ToolOut]:
    """Installed analysis tools and versions (spec section 34). Optional tools may be missing."""
    tools = discover_tools(request.app.state.discovery.binwalk, request.app.state.analysis.ghidra, request.app.state.research.status())
    return [ToolOut(**tool.__dict__) for tool in tools]
