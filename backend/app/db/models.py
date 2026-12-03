from typing import Any

from sqlalchemy import JSON, BigInteger, Boolean, Float, ForeignKey, Identity, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class ProjectRow(Base):
    __tablename__ = "projects"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    name: Mapped[str] = mapped_column(String(120))
    description: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[int] = mapped_column(BigInteger)
    firmware_artifact_id: Mapped[str | None] = mapped_column(String(32), nullable=True)


class ArtifactRow(Base):
    """One artifact (spec section 25): the firmware image, a carved region, an extracted file, a directory..."""

    __tablename__ = "artifacts"
    __table_args__ = (Index("ix_artifacts_project_parent", "project_id", "parent_id"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    parent_id: Mapped[str | None] = mapped_column(ForeignKey("artifacts.id", ondelete="CASCADE"), nullable=True)
    # Role in the tree: firmware, carved, stream, payload, file, directory, symlink, hardlink, device, fifo, socket, other.
    kind: Mapped[str] = mapped_column(String(32))
    # Content type from spec section 13: ELF, TEXT, FILESYSTEM, ...
    file_type: Mapped[str | None] = mapped_column(String(32), nullable=True)
    name: Mapped[str] = mapped_column(String(255))
    # Virtual path: inside the containing filesystem or archive ("/usr/sbin/httpd"), or "/<name>".
    path: Mapped[str] = mapped_column(Text)
    # Where the bytes are, relative to the project directory. None for directories and links.
    storage_path: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Offset and size of the artifact inside its source (original offset and size).
    offset: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    source_size: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    # Size of the stored bytes (extracted size).
    size: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    depth: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    extraction_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    mime: Mapped[str | None] = mapped_column(String(128), nullable=True)
    entropy: Mapped[float | None] = mapped_column(Float, nullable=True)
    md5: Mapped[str | None] = mapped_column(String(32), nullable=True)
    sha1: Mapped[str | None] = mapped_column(String(40), nullable=True)
    sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    architecture: Mapped[str | None] = mapped_column(String(64), nullable=True)
    detection: Mapped[str | None] = mapped_column(String(255), nullable=True)
    details: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, server_default="{}")
    created_at: Mapped[int] = mapped_column(BigInteger)
    analysis_status: Mapped[str] = mapped_column(String(16), default="pending")


class ArtifactRelationshipRow(Base):
    """A typed edge between two artifacts (spec section 24): CONTAINS, EXTRACTED_FROM, DERIVED_FROM, REFERENCES..."""

    __tablename__ = "artifact_relationships"
    __table_args__ = (UniqueConstraint("source_id", "target_id", "kind", name="uq_relationship"),)

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    source_id: Mapped[str] = mapped_column(ForeignKey("artifacts.id", ondelete="CASCADE"), index=True)
    target_id: Mapped[str] = mapped_column(ForeignKey("artifacts.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(32))
    details: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, server_default="{}")
    created_at: Mapped[int] = mapped_column(BigInteger)


class ExtractionRow(Base):
    """Provenance for one extraction or carve (spec section 11)."""

    __tablename__ = "extractions"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    job_id: Mapped[str | None] = mapped_column(ForeignKey("jobs.id", ondelete="SET NULL"), nullable=True)
    parent_artifact_id: Mapped[str] = mapped_column(ForeignKey("artifacts.id", ondelete="CASCADE"), index=True)
    format: Mapped[str] = mapped_column(String(32))
    tool: Mapped[str] = mapped_column(String(64))
    tool_version: Mapped[str | None] = mapped_column(String(128), nullable=True)
    status: Mapped[str] = mapped_column(String(16))
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    source_offset: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    source_size: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    depth: Mapped[int] = mapped_column(Integer)
    generated_count: Mapped[int] = mapped_column(Integer, default=0)
    started_at: Mapped[int] = mapped_column(BigInteger)
    ended_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    details: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, server_default="{}")


class SignatureHitRow(Base):
    """A signature match inside an artifact, from the built-in engine, a custom signature or Binwalk."""

    __tablename__ = "signature_hits"

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    artifact_id: Mapped[str] = mapped_column(ForeignKey("artifacts.id", ondelete="CASCADE"), index=True)
    offset: Mapped[int] = mapped_column(BigInteger)
    size: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    signature: Mapped[str] = mapped_column(String(64))
    label: Mapped[str] = mapped_column(String(64))
    category: Mapped[str] = mapped_column(String(32))
    description: Mapped[str] = mapped_column(Text)
    confidence: Mapped[str] = mapped_column(String(8))
    provider: Mapped[str] = mapped_column(String(16))
    details: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, server_default="{}")


class JobRow(Base):
    __tablename__ = "jobs"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    artifact_id: Mapped[str] = mapped_column(ForeignKey("artifacts.id", ondelete="CASCADE"))
    tool: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(16), default="queued")
    progress: Mapped[float] = mapped_column(Float, default=0.0)
    created_at: Mapped[int] = mapped_column(BigInteger)
    started_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    ended_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    output: Mapped[str | None] = mapped_column(Text, nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    logs: Mapped[list[Any]] = mapped_column(JSON, default=list)
    params: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, server_default="{}")


class AnalysisResultRow(Base):
    """One analyzer run on one artifact (spec sections 50 and 51). The result body lives in the analysis cache."""

    __tablename__ = "analysis_results"
    __table_args__ = (UniqueConstraint("artifact_id", "analyzer", name="uq_analysis_artifact_analyzer"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    artifact_id: Mapped[str] = mapped_column(ForeignKey("artifacts.id", ondelete="CASCADE"), index=True)
    job_id: Mapped[str | None] = mapped_column(ForeignKey("jobs.id", ondelete="SET NULL"), nullable=True)
    analyzer: Mapped[str] = mapped_column(String(64))
    analyzer_version: Mapped[str] = mapped_column(String(32))
    tool: Mapped[str] = mapped_column(String(64))
    tool_version: Mapped[str] = mapped_column(String(255))
    config: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, server_default="{}")
    config_hash: Mapped[str] = mapped_column(String(64))
    input_sha256: Mapped[str] = mapped_column(String(64))
    cache_key: Mapped[str] = mapped_column(String(64), index=True)
    status: Mapped[str] = mapped_column(String(16))  # complete | failed
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    exit_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    output_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    cached: Mapped[bool] = mapped_column(Boolean, default=False, server_default="false")
    started_at: Mapped[int] = mapped_column(BigInteger)
    ended_at: Mapped[int] = mapped_column(BigInteger)
    summary: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, server_default="{}")


class AnnotationRow(Base):
    """A hex viewer bookmark or annotation on a byte range of an artifact."""

    __tablename__ = "annotations"
    __table_args__ = (Index("ix_annotations_artifact_offset", "artifact_id", "offset"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    artifact_id: Mapped[str] = mapped_column(ForeignKey("artifacts.id", ondelete="CASCADE"))
    kind: Mapped[str] = mapped_column(String(16))  # bookmark | annotation
    offset: Mapped[int] = mapped_column(BigInteger)
    length: Mapped[int] = mapped_column(BigInteger, default=1)
    label: Mapped[str] = mapped_column(String(200))
    note: Mapped[str] = mapped_column(Text, default="", server_default="")
    color: Mapped[str | None] = mapped_column(String(16), nullable=True)
    created_at: Mapped[int] = mapped_column(BigInteger)
    updated_at: Mapped[int] = mapped_column(BigInteger)


class FindingRow(Base):
    """A finding (spec section 42) produced by an analyzer from one artifact. Regenerated whenever that analyzer's
    result for the artifact is saved, so findings always match the stored result."""

    __tablename__ = "findings"
    __table_args__ = (
        Index("ix_findings_project_severity", "project_id", "severity"),
        Index("ix_findings_artifact_source", "artifact_id", "source"),
        Index("ix_findings_title_trgm", "title", postgresql_using="gin", postgresql_ops={"title": "gin_trgm_ops"}),
        Index("ix_findings_value_trgm", "value", postgresql_using="gin", postgresql_ops={"value": "gin_trgm_ops"}),
    )

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"))
    artifact_id: Mapped[str] = mapped_column(ForeignKey("artifacts.id", ondelete="CASCADE"))
    # The analyzer that produced it (strings, yara, config-analyzer, web-analyzer, elf-analyzer).
    source: Mapped[str] = mapped_column(String(64))
    # INFORMATION | NOTICE | WARNING | CRITICAL
    severity: Mapped[str] = mapped_column(String(16))
    # Stable machine name: "string:password", "yara:Telnet_Service", "config:empty-password"...
    category: Mapped[str] = mapped_column(String(128))
    title: Mapped[str] = mapped_column(String(255))
    description: Mapped[str] = mapped_column(Text, default="", server_default="")
    # The evidence in one line: the string, the account name, the rule name, the endpoint.
    value: Mapped[str] = mapped_column(Text, default="", server_default="")
    offset: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    length: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    # Where in the artifact's views it shows: {"view": "hex"|"strings"|"config"|"web"|"yara"|"code", ...}
    location: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, server_default="{}")
    details: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, server_default="{}")
    result_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    created_at: Mapped[int] = mapped_column(BigInteger)


class SearchEntryRow(Base):
    """One searchable item pulled out of an analysis result (spec section 45): a string, URL, IP address, symbol,
    function, piece of decompiled code or configuration entry. Rebuilt with the result, like findings."""

    __tablename__ = "search_entries"
    __table_args__ = (
        Index("ix_search_entries_artifact_source", "artifact_id", "source"),
        Index("ix_search_entries_project_kind", "project_id", "kind"),
        Index("ix_search_entries_text_trgm", "text", postgresql_using="gin", postgresql_ops={"text": "gin_trgm_ops"}),
    )

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"))
    artifact_id: Mapped[str] = mapped_column(ForeignKey("artifacts.id", ondelete="CASCADE"))
    source: Mapped[str] = mapped_column(String(64))
    # string | url | ip | symbol | function | decompiled | config | endpoint
    kind: Mapped[str] = mapped_column(String(16))
    text: Mapped[str] = mapped_column(Text)
    # Short label shown with the hit: section, function name, config file format...
    context: Mapped[str] = mapped_column(String(255), default="", server_default="")
    location: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, server_default="{}")


class YaraRuleRow(Base):
    """A custom YARA rule file imported by the user (spec section 22). Built-in rules ship with the code."""

    __tablename__ = "yara_rules"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    name: Mapped[str] = mapped_column(String(120), unique=True)
    source: Mapped[str] = mapped_column(Text)
    sha256: Mapped[str] = mapped_column(String(64))
    rule_names: Mapped[list[Any]] = mapped_column(JSON, default=list)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, server_default="true")
    created_at: Mapped[int] = mapped_column(BigInteger)
    updated_at: Mapped[int] = mapped_column(BigInteger)


class ResearchRunRow(Base):
    """One dynamic analysis run (spec sections 46 and 47): an emulation with syscall tracing and optional GDB
    breakpoints. The run happens in the isolated research worker; the full result is a
    JSON file under the project directory (`result_path`), and the row keeps what lists and filters need."""

    __tablename__ = "research_runs"
    __table_args__ = (Index("ix_research_runs_project_created", "project_id", "created_at"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"))
    artifact_id: Mapped[str] = mapped_column(ForeignKey("artifacts.id", ondelete="CASCADE"), index=True)
    # The extracted filesystem used as the emulated root (`qemu -L`), when there is one.
    rootfs_artifact_id: Mapped[str | None] = mapped_column(ForeignKey("artifacts.id", ondelete="SET NULL"), nullable=True)
    job_id: Mapped[str | None] = mapped_column(ForeignKey("jobs.id", ondelete="SET NULL"), nullable=True)
    kind: Mapped[str] = mapped_column(String(16))  # emulate (other kinds may come later)
    # queued | running | complete | failed | refused | cancelled
    status: Mapped[str] = mapped_column(String(16))
    title: Mapped[str] = mapped_column(String(255))
    config: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, server_default="{}")
    summary: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, server_default="{}")
    # Worker identity, isolation report and tool versions at the time of the run (spec section 50).
    worker: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, server_default="{}")
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    result_path: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[int] = mapped_column(BigInteger)
    started_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    ended_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)


class ComparisonRow(Base):
    """A comparison of two firmware projects (spec section 23). The project holding the older image is `base`, the newer
    one `target`. The result body lives in the analysis cache under `result_key`, named by a digest of every input, so
    the same inputs always give the same stored result."""

    __tablename__ = "comparisons"
    __table_args__ = (Index("ix_comparisons_projects", "base_project_id", "target_project_id"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    base_project_id: Mapped[str] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    target_project_id: Mapped[str] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    # queued | running | complete | failed
    status: Mapped[str] = mapped_column(String(16), default="queued")
    job_id: Mapped[str | None] = mapped_column(ForeignKey("jobs.id", ondelete="SET NULL"), nullable=True)
    engine_version: Mapped[str] = mapped_column(String(32))
    config: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, server_default="{}")
    # Digest of both artifact trees and every analysis result the comparison read; the result's cache key derives from it.
    inputs_digest: Mapped[str | None] = mapped_column(String(64), nullable=True)
    result_key: Mapped[str | None] = mapped_column(String(64), nullable=True)
    cached: Mapped[bool] = mapped_column(Boolean, default=False, server_default="false")
    summary: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, server_default="{}")
    # File pairs diffed on demand: "a_id:b_id" -> {binary_key, functions_key, status, error, job_id}.
    pairs: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, server_default="{}")
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[int] = mapped_column(BigInteger)
    started_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    ended_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
