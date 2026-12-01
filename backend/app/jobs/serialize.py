from app.db.models import ArtifactRow, JobRow
from app.schemas import ArtifactOut, HashesOut, JobOut


def artifact_out(row: ArtifactRow) -> ArtifactOut:
    hashes = None
    if row.md5 and row.sha1 and row.sha256:
        hashes = HashesOut(md5=row.md5, sha1=row.sha1, sha256=row.sha256)
    return ArtifactOut(
        id=row.id,
        project_id=row.project_id,
        parent_id=row.parent_id,
        kind=row.kind,
        name=row.name,
        path=row.path,
        offset=row.offset,
        size=row.size,
        mime=row.mime,
        entropy=row.entropy,
        hashes=hashes,
        architecture=row.architecture,
        detection=row.detection,
        created_at=row.created_at,
        analysis_status=row.analysis_status,
    )


def job_out(row: JobRow) -> JobOut:
    return JobOut.model_validate(row)
