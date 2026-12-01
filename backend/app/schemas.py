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


# --- Phase 3: binary analysis ------------------------------------------------------------


class AnalyzerConfigFieldOut(BaseModel):
    name: str
    kind: str
    default: Any
    minimum: int | None
    maximum: int | None
    choices: list[str]
    description: str


class AnalyzerOut(BaseModel):
    name: str
    title: str
    version: str
    description: str
    supports: list[str] | None
    produces: list[str]
    tool_version: str
    available: bool
    automatic: str
    config: list[AnalyzerConfigFieldOut]


class AnalysisResultOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    artifact_id: str
    job_id: str | None
    analyzer: str
    analyzer_version: str
    tool: str
    tool_version: str
    config: dict[str, Any]
    input_sha256: str
    cache_key: str
    status: str
    error: str | None
    exit_code: int | None
    output_hash: str | None
    cached: bool
    started_at: int
    ended_at: int
    summary: dict[str, Any]
    stale: bool = False


class ArtifactAnalysisOut(BaseModel):
    applicable: list[AnalyzerOut]
    results: list[AnalysisResultOut]


class AnalysisDetailOut(BaseModel):
    result: AnalysisResultOut
    data: dict[str, Any] | None


class AnalysisRequest(BaseModel):
    analyzers: list[str] = Field(min_length=1, max_length=10)
    config: dict[str, dict[str, Any]] = Field(default_factory=dict)
    force: bool = False


class StringOut(BaseModel):
    offset: int
    encoding: str
    length: int
    size: int
    value: str
    categories: list[str] = Field(default_factory=list)
    section: str | None = None


class StringsPageOut(BaseModel):
    total: int
    stored: int
    truncated: bool
    matched: int
    offset: int
    items: list[StringOut]
    counts: dict[str, int]
    encodings: dict[str, int]
    category_labels: dict[str, str]
    min_length: int


class FindingOut(BaseModel):
    category: str
    title: str
    severity: str
    value: str
    offset: int
    count: int


class SearchOut(BaseModel):
    pattern_hex: str
    matches: list[int]
    truncated: bool
    next_start: int | None


class BoundaryOut(BaseModel):
    offset: int
    size: int
    label: str
    kind: str
    source: str
    artifact_id: str | None = None


class AnnotationIn(BaseModel):
    kind: str = Field(default="bookmark", pattern="^(bookmark|annotation)$")
    offset: int = Field(ge=0)
    length: int = Field(default=1, ge=1, le=1 << 40)
    label: str = Field(min_length=1, max_length=200)
    note: str = Field(default="", max_length=10000)
    color: str | None = Field(default=None, pattern="^(neutral|information|success|warning|error)$")


class AnnotationPatch(BaseModel):
    label: str | None = Field(default=None, min_length=1, max_length=200)
    note: str | None = Field(default=None, max_length=10000)
    color: str | None = Field(default=None, pattern="^(neutral|information|success|warning|error)$")
    length: int | None = Field(default=None, ge=1, le=1 << 40)


class AnnotationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    artifact_id: str
    kind: str
    offset: int
    length: int
    label: str
    note: str
    color: str | None
    created_at: int
    updated_at: int


class ProjectAnalysisRow(BaseModel):
    artifact: ArtifactRef
    file_type: str | None
    size: int | None
    result: AnalysisResultOut
