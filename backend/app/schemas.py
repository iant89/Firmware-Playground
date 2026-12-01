from pydantic import BaseModel, ConfigDict, Field, field_validator


class ProjectCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=2000)

    @field_validator("name", "description")
    @classmethod
    def strip(cls, value: str) -> str:
        return value.strip()

    @field_validator("name")
    @classmethod
    def name_not_blank(cls, value: str) -> str:
        if not value:
            raise ValueError("name must not be blank")
        return value


class ProjectOut(BaseModel):
    id: str
    name: str
    description: str
    created_at: int
    firmware_artifact_id: str | None


class HashesOut(BaseModel):
    md5: str
    sha1: str
    sha256: str


class ArtifactOut(BaseModel):
    id: str
    project_id: str
    parent_id: str | None
    kind: str
    name: str
    path: str
    offset: int | None
    size: int | None
    mime: str | None
    entropy: float | None
    hashes: HashesOut | None
    architecture: str | None
    detection: str | None
    created_at: int
    analysis_status: str


class JobOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    project_id: str
    artifact_id: str
    tool: str
    status: str
    progress: float
    created_at: int
    started_at: int | None
    ended_at: int | None
    output: str | None
    error: str | None
    logs: list[str]


class UploadOut(BaseModel):
    artifact: ArtifactOut
    job: JobOut
