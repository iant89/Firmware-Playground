from typing import Any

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
    file_type: str | None
    name: str
    path: str
    offset: int | None
    source_size: int | None
    size: int | None
    depth: int
    has_content: bool
    extraction_id: str | None
    mime: str | None
    entropy: float | None
    hashes: HashesOut | None
    architecture: str | None
    detection: str | None
    details: dict[str, Any]
    created_at: int
    analysis_status: str
    child_count: int | None = None


class ArtifactRef(BaseModel):
    id: str
    name: str
    kind: str
    path: str


class ExtractionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    project_id: str
    job_id: str | None
    parent_artifact_id: str
    format: str
    tool: str
    tool_version: str | None
    status: str
    error: str | None
    source_offset: int | None
    source_size: int | None
    depth: int
    generated_count: int
    started_at: int
    ended_at: int | None
    details: dict[str, Any]


class RelationshipOut(BaseModel):
    id: int
    kind: str
    source: ArtifactRef
    target: ArtifactRef
    details: dict[str, Any]


class SignatureHitOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    artifact_id: str
    offset: int
    size: int | None
    signature: str
    label: str
    category: str
    description: str
    confidence: str
    provider: str
    details: dict[str, Any]


class ArtifactDetailOut(BaseModel):
    artifact: ArtifactOut
    ancestors: list[ArtifactRef]
    extraction: ExtractionOut | None
    relationships: list[RelationshipOut]
    relationships_truncated: bool


class DiscoveryRequest(BaseModel):
    max_depth: int | None = Field(default=None, ge=0, le=32)


class ToolOut(BaseModel):
    id: str
    name: str
    kind: str
    installed: bool
    version: str | None
    required: bool
    capabilities: list[str]
    note: str | None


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
    params: dict[str, Any] = Field(default_factory=dict)


class UploadOut(BaseModel):
    artifact: ArtifactOut
    job: JobOut
