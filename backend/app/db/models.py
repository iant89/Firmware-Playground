from typing import Any

from sqlalchemy import JSON, BigInteger, Float, ForeignKey, Identity, Index, Integer, String, Text, UniqueConstraint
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
