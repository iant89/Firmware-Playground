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


# --- Phase 4: reverse engineering -------------------------------------------------------
# Addresses are hex strings ("0x401000"): JavaScript numbers cannot hold every 64-bit address.


class CodeRegionOut(BaseModel):
    name: str
    start: str
    end: str
    offset: int
    executable: bool


class CodeSourceOut(BaseModel):
    """One code-analysis provider for this artifact: Capstone (`disassembly`) or Ghidra."""

    analyzer: str
    title: str
    available: bool
    problem: str | None = None
    result: "AnalysisResultOut | None" = None


class CodeOverviewOut(BaseModel):
    source: str | None  # the provider whose functions and references are shown: disassembly | ghidra | None (nothing yet)
    sources: list[CodeSourceOut]
    arch: str | None = None
    arch_label: str | None = None
    bits: int | None = None
    endianness: str | None = None
    entry: str | None = None
    image_base: str | None = None
    language: str | None = None
    regions: list[CodeRegionOut] = []
    counts: dict[str, Any] = {}
    truncated: list[str] = []
    warnings: list[str] = []


class FunctionOut(BaseModel):
    address: str
    name: str
    end: str
    size: int
    kind: str
    thunk_for: str | None = None
    thumb: bool = False
    blocks: int
    instructions: int | None = None
    calls: int
    callers: int
    decompiled: bool = False
    signature: str | None = None
    source: str | None = None
    error: str | None = None


class FunctionPageOut(BaseModel):
    source: str
    total: int
    matched: int
    offset: int
    items: list[FunctionOut]


class SymbolOut(BaseModel):
    name: str
    address: str | None
    size: int | None = None
    type: str
    binding: str | None = None
    section: str | None = None
    source: str
    is_function: bool = False


class SymbolPageOut(BaseModel):
    source: str
    total: int
    matched: int
    offset: int
    types: dict[str, int]
    items: list[SymbolOut]


class XrefOut(BaseModel):
    source: str  # from address
    target: str
    kind: str  # call | jump | data
    source_function: str | None = None
    source_function_address: str | None = None
    target_label: str | None = None
    string: str | None = None


class XrefPageOut(BaseModel):
    address: str
    label: str | None
    direction: str
    total: int
    items: list[XrefOut]


class BlockOut(BaseModel):
    start: str
    end: str
    successors: list[str]


class FunctionDetailOut(BaseModel):
    function: FunctionOut
    blocks: list[BlockOut]
    callers: list[XrefOut]
    callees: list[XrefOut]
    strings: list[XrefOut]
    data: list[XrefOut]


class InstructionRefOut(BaseModel):
    target: str
    kind: str
    label: str | None = None
    string: str | None = None


class InstructionOut(BaseModel):
    address: str
    offset: int | None
    size: int
    bytes: str
    mnemonic: str
    operands: str
    kind: str | None = None
    target: str | None = None
    target_label: str | None = None
    label: str | None = None
    block_start: bool = False
    xrefs: int = 0
    refs: list[InstructionRefOut] = []


class ListingOut(BaseModel):
    source: str
    arch: str
    thumb: bool
    address: str
    function: FunctionOut | None
    previous: FunctionOut | None
    next: FunctionOut | None
    instructions: list[InstructionOut]
    truncated: bool


class DecompiledLinkOut(BaseModel):
    name: str
    address: str


class DecompiledOut(BaseModel):
    function: FunctionOut
    code: str | None
    error: str | None
    links: list[DecompiledLinkOut]
    ghidra: str | None


# --- Phase 5: findings, YARA, configuration, web applications, search, graph ---------------


class ProjectFindingOut(BaseModel):
    """A finding (spec section 42). `artifact` is the artifact that produced it; `location` says which view shows it."""

    id: int
    artifact: ArtifactRef
    source: str
    severity: str
    category: str
    title: str
    description: str
    value: str
    offset: int | None
    length: int | None
    location: dict[str, Any]
    details: dict[str, Any]
    created_at: int


class FindingsPageOut(BaseModel):
    total: int
    offset: int
    items: list[ProjectFindingOut]
    by_severity: dict[str, int]
    by_source: dict[str, int]


class YaraRuleIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    source: str = Field(min_length=1, max_length=1 << 20)
    enabled: bool = True

    @field_validator("name")
    @classmethod
    def _name(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("name must not be blank")
        return value


class YaraRulePatch(BaseModel):
    enabled: bool | None = None
    source: str | None = Field(default=None, min_length=1, max_length=1 << 20)


class YaraRuleOut(BaseModel):
    id: str
    name: str
    builtin: bool
    enabled: bool
    rule_names: list[str]
    sha256: str
    source: str | None = None
    created_at: int | None = None
    updated_at: int | None = None


class YaraStatusOut(BaseModel):
    available: bool
    version: str | None
    ruleset: str | None
    rules: list[YaraRuleOut]


class YaraScanRequest(BaseModel):
    recursive: bool = False
    force: bool = False
    timeout: int = Field(default=60, ge=5, le=600)


class SearchHitOut(BaseModel):
    kind: str
    text: str
    context: str
    artifact: ArtifactRef
    location: dict[str, Any]
    severity: str | None = None


class SearchGroupOut(BaseModel):
    kind: str
    label: str
    total: int
    hits: list[SearchHitOut]


class GlobalSearchOut(BaseModel):
    query: str
    groups: list[SearchGroupOut]


class GraphNodeOut(BaseModel):
    id: str
    kind: str  # artifact | function | rule
    label: str
    artifact_id: str | None = None
    artifact_kind: str | None = None
    file_type: str | None = None
    path: str | None = None
    address: int | None = None
    findings: int = 0
    severity: str | None = None
    expandable: bool = False
    collapsed: int = 0


class GraphEdgeOut(BaseModel):
    source: str
    target: str
    kind: str
    label: str | None = None


class GraphOut(BaseModel):
    nodes: list[GraphNodeOut]
    edges: list[GraphEdgeOut]
    focus: str | None
    truncated: bool
    kinds: list[str]
