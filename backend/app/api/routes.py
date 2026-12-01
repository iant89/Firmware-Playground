"""REST endpoints under /api."""

import asyncio
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_session
from app.db.models import ArtifactRow, JobRow, ProjectRow
from app.ids import new_id, now_ms
from app.jobs.runner import HASH_TOOL
from app.jobs.serialize import artifact_out, job_out
from app.schemas import ArtifactOut, JobOut, ProjectCreate, ProjectOut, UploadOut
from app.storage.files import ORIGINAL_RELPATH, display_name

router = APIRouter(prefix="/api")
Session = Annotated[AsyncSession, Depends(get_session)]


def project_out(row: ProjectRow) -> ProjectOut:
    return ProjectOut(
        id=row.id,
        name=row.name,
        description=row.description,
        created_at=row.created_at,
        firmware_artifact_id=row.firmware_artifact_id,
    )


async def require_project(session: AsyncSession, project_id: str) -> ProjectRow:
    project = await session.get(ProjectRow, project_id)
    if project is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"project {project_id} not found")
    return project


@router.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@router.get("/projects", response_model=list[ProjectOut])
async def list_projects(session: Session) -> list[ProjectOut]:
    rows = (await session.scalars(select(ProjectRow).order_by(ProjectRow.created_at.desc()))).all()
    return [project_out(row) for row in rows]


@router.post("/projects", status_code=status.HTTP_201_CREATED, response_model=ProjectOut)
async def create_project(body: ProjectCreate, session: Session) -> ProjectOut:
    row = ProjectRow(id=new_id("proj_"), name=body.name, description=body.description, created_at=now_ms())
    session.add(row)
    await session.commit()
    return project_out(row)


@router.get("/projects/{project_id}", response_model=ProjectOut)
async def get_project(project_id: str, session: Session) -> ProjectOut:
    return project_out(await require_project(session, project_id))


@router.get("/projects/{project_id}/artifacts", response_model=list[ArtifactOut])
async def list_artifacts(
    project_id: str,
    session: Session,
    parent_id: Annotated[str | None, Query(max_length=32)] = None,
    file_type: Annotated[str | None, Query(max_length=32)] = None,
    kind: Annotated[str | None, Query(max_length=32)] = None,
    limit: Annotated[int, Query(ge=1, le=5000)] = 1000,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[ArtifactOut]:
    """Artifacts in creation order. Filter by parent, section 13 type or kind; page with limit/offset."""
    await require_project(session, project_id)
    query = select(ArtifactRow).where(ArtifactRow.project_id == project_id)
    if parent_id is not None:
        query = query.where(ArtifactRow.parent_id == parent_id)
    if file_type is not None:
        query = query.where(ArtifactRow.file_type == file_type.upper())
    if kind is not None:
        query = query.where(ArtifactRow.kind == kind)
    rows = (await session.scalars(query.order_by(ArtifactRow.created_at, ArtifactRow.id).offset(offset).limit(limit))).all()
    return [artifact_out(row) for row in rows]


@router.get("/projects/{project_id}/jobs", response_model=list[JobOut])
async def list_jobs(project_id: str, session: Session) -> list[JobOut]:
    await require_project(session, project_id)
    rows = (
        await session.scalars(select(JobRow).where(JobRow.project_id == project_id).order_by(JobRow.created_at.desc()))
    ).all()
    return [job_out(row) for row in rows]


@router.get("/jobs/{job_id}", response_model=JobOut)
async def get_job(job_id: str, session: Session) -> JobOut:
    row = await session.get(JobRow, job_id)
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"job {job_id} not found")
    return job_out(row)


@router.post(
    "/projects/{project_id}/firmware",
    status_code=status.HTTP_201_CREATED,
    response_model=UploadOut,
)
async def upload_firmware(
    project_id: str,
    request: Request,
    session: Session,
    name: Annotated[str | None, Query(max_length=1024)] = None,
) -> UploadOut:
    """Streams a raw firmware image to disk. Hashing runs afterwards as a job.

    Only one firmware image per project. The row is locked so two concurrent
    uploads cannot both succeed.
    """
    settings = request.app.state.settings
    files = request.app.state.files
    runner = request.app.state.runner

    project = await session.get(ProjectRow, project_id, with_for_update=True)
    if project is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"project {project_id} not found")
    if project.firmware_artifact_id is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, "this project already has firmware")

    files.firmware_dir(project_id).mkdir(parents=True, exist_ok=True)
    part = files.part_path(project_id)
    received = 0
    try:
        with part.open("wb") as handle:
            async for chunk in request.stream():
                received += len(chunk)
                if received > settings.max_upload_bytes:
                    raise HTTPException(
                        status.HTTP_413_CONTENT_TOO_LARGE,
                        f"firmware exceeds the {settings.max_upload_bytes} byte limit",
                    )
                await asyncio.to_thread(handle.write, chunk)
        if received == 0:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "firmware is empty")
        files.finalize_original(project_id)
    except BaseException:
        files.remove_partial(project_id)
        raise

    now = now_ms()
    firmware_name = display_name(name)
    artifact = ArtifactRow(
        id=new_id("art_"),
        project_id=project_id,
        parent_id=None,
        kind="firmware",
        file_type="FIRMWARE",
        name=firmware_name,
        path=f"/{firmware_name}",
        storage_path=ORIGINAL_RELPATH,
        offset=0,
        size=received,
        depth=0,
        details={},
        created_at=now,
        analysis_status="pending",
    )
    job = JobRow(
        id=new_id("job_"),
        project_id=project_id,
        artifact_id=artifact.id,
        tool=HASH_TOOL,
        status="queued",
        progress=0.0,
        created_at=now,
        logs=["Queued"],
    )
    project.firmware_artifact_id = artifact.id
    session.add_all([artifact, job])
    await session.commit()
    await runner.submit(job.id)
    return UploadOut(artifact=artifact_out(artifact), job=job_out(job))
